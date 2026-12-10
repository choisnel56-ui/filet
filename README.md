<p align="center"><img src="icones/filet.svg" width="110" alt="Icône de Filet"></p>

# Filet — analyseur de trafic réseau pour Linux et Windows

**Filet** capture les paquets qui circulent sur votre réseau et les affiche de façon
lisible, en français : qui parle à qui, avec quel protocole, et ce qui se dit.
C'est un outil simple et léger, inspiré des grands analyseurs réseau, pour
comprendre un problème de connexion, voir quels sites une machine contacte ou
apprendre comment fonctionne un réseau.

![Fenêtre principale de Filet](captures-ecran/fenetre-principale.png)

## Fonctionnalités

- **Capture en direct** sur l'interface de votre choix (ou toutes à la fois),
  avec un filtre de capture optionnel (`port 53`, `host 192.168.1.1`…).
- **Liste des paquets colorée par protocole** : TCP, UDP, DNS, mDNS, HTTP, TLS,
  QUIC, SSH, ARP, ICMP, ICMPv6, DHCP, NTP…
- **Anomalies en rouge** : connexion TCP refusée (RST), nom DNS introuvable,
  erreur ICMP, réponse HTTP 4xx/5xx.
- **Résumés lisibles** : « Qui a 192.168.1.1 ? », requêtes et réponses DNS,
  `GET /page`, nom du site HTTPS visité (SNI)…
- **Détail de chaque paquet**, couche par couche, avec les **octets en
  hexadécimal** : cliquer sur une couche surligne ses octets.
- **Filtre d'affichage** avec validation en direct (vert / rouge) et aide (F1).
- **Suivre le flux TCP** : reconstitue la conversation complète entre client
  et serveur.
- **Statistiques** : protocoles, conversations, machines les plus actives.
- **Fichiers** : ouvre les captures `.pcap` et `.pcapng`, enregistre en `.pcap`
  (tous les paquets ou seulement ceux affichés), compatibles avec les autres
  analyseurs.

| Suivre un flux TCP | Statistiques |
|---|---|
| ![Suivi de flux](captures-ecran/flux-tcp.png) | ![Statistiques](captures-ecran/statistiques.png) |

## Installation sous Windows 10 / 11

1. Ouvrez la page [**Releases**](https://github.com/choisnel56-ui/filet/releases)
   et téléchargez **Filet-Installation-….exe**.
2. Lancez-le. Si Windows affiche « Windows a protégé votre ordinateur », cliquez
   sur **Informations complémentaires** puis **Exécuter quand même** (le
   programme n'est pas signé numériquement).
3. Pour capturer le trafic, Filet a besoin du pilote gratuit
   [**Npcap**](https://npcap.com/#download) : téléchargez « Npcap installer » et
   gardez les options proposées. L'installateur de Filet vous le propose s'il
   manque. Sans Npcap, Filet peut quand même ouvrir des fichiers de capture.

Filet apparaît ensuite dans le menu Démarrer (et sur le bureau si vous l'avez
choisi). Il se désinstalle depuis **Paramètres → Applications**.

![Filet sous Windows 11 : les sites contactés (nom SNI) et le détail d'un paquet](captures-ecran/windows.png)

Le programme Windows est fabriqué et testé automatiquement par GitHub à chaque
modification (voir `.github/workflows/windows.yml`).

## Installation sous Linux

Testé sous Debian 13 et Linux Mint (bureau Cinnamon). Il faut Python 3.10 ou plus.

```sh
git clone https://github.com/choisnel56-ui/filet.git
cd filet
./installer.sh
```

Le script prépare un environnement Python dans le dossier (`.venv`), installe
PySide6 et Scapy, puis ajoute Filet au menu des applications avec son icône.

### Capturer sans mot de passe

Filet utilise `dumpcap` pour capturer. Pour qu'un utilisateur normal puisse
capturer sans être administrateur :

```sh
sudo apt install wireshark-common      # fournit dumpcap
sudo dpkg-reconfigure wireshark-common # répondre « Oui »
sudo usermod -aG wireshark $USER       # puis fermer la session et se reconnecter
```

Sans `dumpcap`, Filet se rabat sur `tcpdump` et demande le mot de passe
administrateur au lancement de chaque capture.

### Lancer

Depuis le menu des applications (« Filet », catégorie Réseau), ou :

```sh
./lancer-filet                 # fenêtre vide
./lancer-filet capture.pcap    # ouvrir directement un fichier
```

Une petite capture d'exemple est fournie : `captures-ecran/demo.pcap`.

## Filtre d'affichage

![Filtre d'affichage](captures-ecran/filtre.png)

| Expression | Affiche |
|---|---|
| `tcp`, `udp`, `dns`, `arp`, `tls`, `http`, `icmp`… | les paquets de ce protocole |
| `ip.addr == 192.168.1.10` | ce qui part de cette adresse ou y arrive |
| `ip.addr == 192.168.1.0/24` | tout un réseau |
| `ip.src == …` / `ip.dst == …` | un seul sens |
| `port == 443`, `tcp.port == 22`, `udp.port == 53` | un port |
| `eth.addr == aa:bb:cc:dd:ee:ff` | une adresse MAC |
| `dns.qry.name contains google` | les requêtes DNS pour ce nom |
| `tls.sni contains youtube` | les connexions HTTPS vers ce site |
| `http.host`, `http.uri`, `http.code >= 400` | HTTP |
| `tcp.flags.syn`, `tcp.flags.rst` | drapeaux TCP |
| `frame.len > 1000` | la taille du paquet |
| `frame contains "mot"` | un texte dans le contenu brut |

On combine avec `and` / `&&`, `or` / `||`, `not` / `!` et des parenthèses :
`ip.addr == 192.168.1.20 and not (tls or quic)`.

## Raccourcis

| Touche | Action |
|---|---|
| Ctrl+E / Ctrl+Maj+E | démarrer / arrêter la capture |
| Ctrl+O / Ctrl+S | ouvrir / enregistrer |
| Ctrl+T | suivre le flux TCP du paquet sélectionné |
| Ctrl+I | statistiques |
| F1 | aide sur les filtres |

Le clic droit sur un paquet propose : filtrer sur la conversation ou une
machine, afficher ou masquer un protocole, copier la ligne ou les octets.

## Limites

- Filet reconnaît une vingtaine de protocoles courants, pas des milliers.
- Le contenu chiffré (HTTPS, QUIC, SSH) reste illisible : on voit qui parle à
  qui, pas ce qui se dit.
- Au-delà de quelques centaines de milliers de paquets, l'affichage ralentit.
- N'analysez que des réseaux qui vous appartiennent ou pour lesquels vous avez
  une autorisation.

## Fonctionnement

| Fichier | Rôle |
|---|---|
| `filet/capture.py` | capture : `dumpcap`/`tcpdump` sous Linux, Npcap sous Windows ; ouvre et enregistre les fichiers |
| `filet/verifier.py` | autotest (`Filet --verifier`) lancé après chaque fabrication |
| `packaging/windows/` | fabrication de `Filet.exe` (PyInstaller) et de l'installateur (Inno Setup) |
| `filet/dissect.py` | décode les paquets avec [Scapy](https://scapy.net) : résumés, champs, détails |
| `filet/filtre.py` | analyseur du langage de filtre d'affichage |
| `filet/app.py` | interface graphique [Qt for Python (PySide6)](https://doc.qt.io/qtforpython/) |

## Licence

[MIT](LICENSE) — libre d'utilisation, de modification et de redistribution.
