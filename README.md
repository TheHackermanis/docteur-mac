# Docteur Mac

Application native macOS (Swift 6 / SwiftUI + AppKit, binaire universel Apple Silicon & Intel) conçue pour diagnostiquer, sécuriser, analyser et nettoyer votre Mac.

## Téléchargement

Téléchargez la dernière version prête à l'emploi depuis la page [GitHub Releases](https://github.com/TheHackermanis/docteur-mac/releases/latest) (`Docteur-Mac-1.1.0.dmg` ou `.zip`).

> L'application étant signée ad-hoc en local (sans certificat Apple Developer payant), au premier lancement faites **Clic droit → Ouvrir** sur `Docteur Mac.app` ou exécutez `xattr -cr "/Applications/Docteur Mac.app"`.

## Fonctionnalités

- **Antivirus multi-couches** :
  - Moteur YARA natif chargeant les règles officielles Apple XProtect (`XProtect.yara`, `XPScripts.yr`, `XProtect.plist`) + règles intégrées.
  - Heuristiques comportementales macOS (infostealers, droppers, contournement de quarantaine `xattr`, reverse shells, mineurs, entropie Shannon) et test EICAR.
  - Vérification de signature et notarisation via `Security.framework`.
  - Bouclier temps réel basé sur `FSEvents` avec notifications macOS.
  - Audit de persistance (`LaunchAgents`, `LaunchDaemons`, profils shell, `/etc/hosts`, extensions navigateurs).
  - Coffre de quarantaine chiffré AES-256-GCM avec restauration et exclusions.
  - Vérification des protections natives macOS (XProtect, SIP, Gatekeeper, FileVault, Pare-feu, Mode furtif).
- **Analyste système en temps réel** :
  - Télémétrie CPU et Mémoire (APIs Mach + Swift Charts), pression mémoire et Swap.
  - Batterie & Énergie via `IOKit` (charge, puissance instantanée en Watts, santé réelle, cycles, température, autonomie).
  - Processus groupés par application et verdict automatique « Pourquoi mon Mac rame ? ».
- **Éboueur intelligent** :
  - Nettoyage sécurisé des caches d'apps, navigateurs, journaux, anciens installateurs `.dmg`/`.pkg`, caches développeur et Corbeille.
  - Explorateur de gros fichiers et détecteur de doublons SHA-256 en 3 passes.
- **Applications & Démarrage** :
  - Désinstalleur propre (app + fichiers `~/Library` associés), détecteur de résidus orphelins et gestionnaire d'agents au démarrage.
- **Réseau** :
  - Débit `↓` / `↑` en direct, latence DNS et connexions TCP actives (`lsof`).
- **Barre des menus personnalisable** :
  - Active dès le lancement avec sélection à la carte des indicateurs en haut de l'écran et des modules dans le menu déroulant.

## Compilation

Prérequis : macOS 15+, Xcode, `xcodegen` (`brew install xcodegen`).

```zsh
./build.sh
```

Le script génère `DocteurMac.xcodeproj`, compile la version Release et produit `Docteur Mac.app` à la racine du projet.
