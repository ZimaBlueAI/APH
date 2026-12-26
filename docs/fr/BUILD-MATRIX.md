[中文](../BUILD-MATRIX.md) · [English](../en/BUILD-MATRIX.md) · [Français](../fr/BUILD-MATRIX.md)

# Matrice de compilation d’APH v0.3.0

Ces cibles décrivent les paquets prévus. Consultez la publication pour connaître les fichiers disponibles. APH utilise Rust sans code unsafe ni crate tierce.

| Paquet | Cible Rust |
|---|---|
| `aph-v0.3.0-windows-x86_64.zip` | `x86_64-pc-windows-msvc` |
| `aph-v0.3.0-windows-aarch64.zip` | `aarch64-pc-windows-msvc` |
| `aph-v0.3.0-linux-x86_64.tar.gz` | `x86_64-unknown-linux-musl` |
| `aph-v0.3.0-linux-aarch64.tar.gz` | `aarch64-unknown-linux-musl` |
| `aph-v0.3.0-darwin-x86_64.tar.gz` | `x86_64-apple-darwin` |
| `aph-v0.3.0-darwin-aarch64.tar.gz` | `aarch64-apple-darwin` |

## Compiler depuis la racine du dépôt

Installez Rust et Cargo. Sous Windows, utilisez les outils MSVC correspondant à la cible. Sous macOS, installez les outils en ligne de commande de Xcode. Exécutez le script sur le système cible.

Windows

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\package-release.ps1
```

Linux / macOS

```sh
bash ./scripts/package-release.sh
```

Pour compiler la version Intel sur Apple Silicon, ajoutez la cible Intel et sélectionnez-la explicitement. Sous Linux, le script utilise musl si disponible, sinon la cible GNU. Contrôlez la cible effective dans le journal de compilation.

```sh
rustup target add x86_64-apple-darwin
bash ./scripts/package-release.sh --target x86_64-apple-darwin
```

Les archives et les fichiers SHA-256 associés se trouvent dans `dist/`. Testez l’exécution sur l’architecture cible après une compilation croisée.

## Déployer un programme précompilé

Extrayez le paquet adapté à la machine. Dans le dossier extrait, lancez `.\deploy.ps1` sous Windows ou `bash ./deploy.sh` sous Linux et macOS. La machine cible peut se passer de Rust. Vérifiez le déploiement depuis un autre dossier.

```sh
aph doctor
aph verify
aph test --all
aph docs --lang fr
```

Pour une installation hors ligne, utilisez `scripts/bootstrap-install.ps1 -Bundle CHEMIN` ou `bash ./scripts/bootstrap-install.sh --bundle CHEMIN`. Pour sélectionner une publication, utilisez respectivement `-Tag` et `--tag`.

## Préparer une publication

Réunissez les six archives dans `dist/`. Le script PowerShell `scripts/collect-and-release.ps1` utilise `git archive` pour les deux archives sources. Contrôlez les huit archives et la liste signée des empreintes. La signature du tag et la publication externe sont deux opérations distinctes. Vérifiez le tag signé avec `git verify-tag v0.3.0`.

[Guide de développement](developer-guide.html#d6)
