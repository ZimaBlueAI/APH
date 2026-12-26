<p align="center"><img src="assets/aph-logo.svg" width="108" alt="APH"></p>

# APH · Agent Privacy Hooks

[中文](README.md) · [English](README.en.md) · [Français](README.fr.md)

APH permet d’examiner l’activité locale des assistants de code, de vérifier les appels d’outils selon une politique et de surveiller les fichiers sélectionnés. Il fonctionne en local sans appeler de modèle de langage. L’espace de travail Rust n’utilise aucune crate tierce.

[Générateur de commandes](docs/fr/index.html) · [Guide utilisateur](docs/fr/user-guide.html) · [Bonnes pratiques](docs/fr/best-practices.html) · [Développement](docs/fr/developer-guide.html) · [Compilation](docs/fr/BUILD-MATRIX.md)

## Premier démarrage

Installez Rust et Cargo, puis choisissez la commande adaptée à votre système à la racine du dépôt. Les scripts copient le programme, la configuration et les guides hors ligne dans `~/.aph/` et ajoutent le dossier des exécutables au PATH.

Windows · PowerShell

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

macOS / Linux

```sh
bash ./scripts/install.sh
```

Si vous disposez d’un paquet précompilé, extrayez-le et lancez `.\deploy.ps1` ou `bash ./deploy.sh`. Ouvrez un nouveau terminal et vérifiez l’installation.

```sh
aph doctor
aph status
aph verify
aph test --all
aph docs --lang fr --open
```

## Examiner l’activité locale

```sh
aph session --list
aph session --agent cursor,trae,qodor,orca,codewhale,deepseek-harness,opencode
aph session --watch 5
```

Par défaut, la période couvre les dernières 48 heures. La dernière commande attend cinq secondes entre les contrôles. Ctrl+C arrête la surveillance. Les alias sont regroupés, notamment `qodor` pour Qoder, `codew` et `deepseek-tui` pour CodeWhale, et `dsh` pour DeepSeek Harness.

Pour sélectionner les agents et outils en ligne de commande à partir des sous-modules locaux, adaptez le chemin. APH utilise le nom des sous-dossiers directs sans lire le contenu des dépôts.

```sh
aph session --list --submodules "./submodules"
aph session --submodules "./submodules" --watch 5 --count 3 --format json
```

Chaque ligne JSON correspond à un relevé. Les noms de processus et les modifications de journaux sont des indices. Les processus brefs, les commandes hébergées par des interpréteurs et les tâches distantes peuvent passer inaperçus. Seul Codex bénéficie de contrôles supplémentaires sur les événements Goal et les quotas. Utilisez `NO_COLOR` ou `--no-color` pour du texte brut.

## Connecter un client

```sh
aph install --agent cursor
aph install --agent orca
aph profile use research
aph audit --today
```

L’aperçu de l’installation indique les modèles. L’hôte doit transmettre les événements à `aph check` et appliquer la décision allow, ask ou deny. Consultez les exemples [Claude Code](adapters/claude-code/README.md), [Antigravity](adapters/antigravity/README.md), [Codex](adapters/codex/README.md), [OpenCode](adapters/opencode/README.md) et [CodeWhale](adapters/codewhale/README.md). Testez le client installé avec des données fictives.

Les profils sont `default`, `commercial`, `research` et `strict`. Le moteur contrôle l’accès aux identifiants, aux données personnelles et aux fichiers sensibles, les opérations risquées, les modifications de politiques et les requêtes réseau. La journalisation des commandes et événements bruts est désactivée par défaut. Utilisez l’isolation système pour restreindre le réseau.

## Protéger les fichiers et examiner les journaux

Exécutez les exemples séparément. Adaptez les chemins à un dossier de test.

```sh
aph watch --guard ./data --mode alert
aph run --guard ./data --mode alert -- codex
aph session scan --no-secrets --top 5
aph session leaks --min-severity high
aph session backup --to ./aph-backup --redact-backup
aph session clean --mode slim --min-size-mb 100 --keep-tail-mb 4
aph session restore --from ./aph-backup
```

Le mode alerte signale les modifications. La restauration nécessite des fichiers de référence et des copies disponibles. Les sauvegardes, nettoyages et restaurations restent des simulations sans `--apply`. Une sauvegarde expurgée ne récupère pas les secrets d’origine. Les sources personnalisées de `~/.aph/session-sources.toml` peuvent participer à la maintenance. Indiquez uniquement des dossiers réservés aux journaux.

## Compiler et contribuer

```sh
cargo test --workspace
cargo build --release --workspace
```

Accompagnez chaque nouvelle règle de tests positifs et négatifs. Utilisez des données fictives et excluez les journaux locaux, identifiants et fichiers de compilation des commits. Voir [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

Les textes complets anglais et chinois figurent dans [LICENSE](LICENSE) et [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md). Le projet utilise `LicenseRef-APH-NC-NoClaude-1.0`. La section 2B précise les exclusions et la section 2B(d) l’exception pour les utilisateurs indépendants. Pour une autorisation commerciale, écrivez à business@zimablueai.com.
