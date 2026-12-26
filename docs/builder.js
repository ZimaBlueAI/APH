const os = document.getElementById('sel-os')
const agent = document.getElementById('sel-agent')
const scene = document.getElementById('sel-scene')
const output = document.getElementById('builder-out')
const note = document.getElementById('builder-note')
const binaries = {
  codex:'codex', 'claude-code':'claude', antigravity:'agy', 'grok-build':'grok',
  cursor:'cursor-agent', qoder:'qodercli', orca:'orca', codewhale:'codewhale',
  'deepseek-harness':'dsh', opencode:'opencode', 'gemini-cli':'gemini', pi:'pi',
  'hermes-agent':'hermes', openclaw:'openclaw',
}
const focus = 'cursor,trae,qoder,orca,codewhale,deepseek-harness,opencode'
if (/Mac/.test(navigator.platform)) os.value = 'mac'
if (/Linux/.test(navigator.platform)) os.value = 'linux'

const hints = {
  "zh": {
    "snapshot": "只读。进程数包含同名子进程。只有 Codex 会额外读取最近的 JSONL 尾部来估计 Goal 触发次数。",
    "monitor": "每轮完成后等待 5 秒。按 Ctrl+C 停止，运行中的客户端不受影响。",
    "submodules": "请核对目录。仅用一级子目录名筛选工具，巡检范围仍是本机进程和日志。",
    "json": "每轮输出一行 JSON，第三轮结束后自动退出。",
    "scan": "仅统计文件大小和路径。终端会显示文件名，分享前请检查路径。",
    "session-clean": "先读取日志检查风险，再预览瘦身计划。新增的只读目录不会自动加入清理范围。",
    "research-run": "先确认 ./data 和指定命令存在。仅告警，工具启动后拥有自己的终端。",
    "watch-only": "把 ./data 改为已有目录。每 300 毫秒检查一次，默认不会自动恢复文件。",
    "gate-stop": "请核对两个文件路径和测试命令。该命令会在当前目录执行 cargo test。",
    "token-save": "检查工作区与全局规则文件的长度。",
    "skill-audit": "扫描结果供人工复核，包含全局配置。",
    "install": "在 APH 源码目录运行，需要 Rust 和 Cargo。安装完成后新开终端，运行 aph doctor。"
  },
  "en": {
    "snapshot": "Read-only. The count includes child processes with the same name. Only Codex JSONL tails are read for Goal events.",
    "monitor": "Wait five seconds after each check. Ctrl+C stops monitoring and leaves clients running.",
    "submodules": "Replace ./submodules with your directory. Only immediate folder names select tools. APH checks local processes and logs.",
    "json": "Print one JSON object per line and stop after three checks.",
    "scan": "Report sizes and paths only. Review file names before sharing the output.",
    "session-clean": "Check logs for leaks, then preview trimming. New read-only sources stay outside cleanup.",
    "research-run": "Check that ./data and the command exist. This uses alert mode and leaves the terminal to the tool.",
    "watch-only": "Choose an existing folder. APH checks every 300 ms without restoring files in alert mode.",
    "gate-stop": "Check both paths and the test command. This runs cargo test in the current directory.",
    "token-save": "Check the length of project and global rule files.",
    "skill-audit": "Includes global configuration. Review findings manually.",
    "install": "Run from the APH source directory with Rust and Cargo installed. Open a new terminal and run aph doctor."
  },
  "fr": {
    "snapshot": "Lecture seule. Le décompte inclut les processus enfants de même nom. Seule la fin des fichiers JSONL de Codex est lue pour relever les événements Goal.",
    "monitor": "Le contrôle reprend après cinq secondes. Ctrl+C arrête la surveillance et laisse les clients ouverts.",
    "submodules": "Remplacez ./submodules par votre dossier. Les noms des sous-dossiers directs déterminent les outils à surveiller. APH vérifie les processus et journaux locaux.",
    "json": "Une ligne JSON par contrôle. Arrêt après trois contrôles.",
    "scan": "Seuls les volumes et les chemins sont affichés. Vérifiez les noms des fichiers avant tout partage.",
    "session-clean": "Recherchez les fuites, puis prévisualisez la réduction des journaux. Les nouvelles sources en lecture seule sont exclues du nettoyage.",
    "research-run": "Vérifiez que le dossier ./data et la commande existent. APH signale les anomalies et laisse le terminal à l’outil.",
    "watch-only": "Choisissez un dossier existant. En mode alerte, APH vérifie les fichiers toutes les 300 ms sans les restaurer.",
    "gate-stop": "Vérifiez les deux chemins et la commande de test. Cette commande lance cargo test dans le dossier courant.",
    "token-save": "Vérifiez la taille des règles du projet et des règles globales.",
    "skill-audit": "La vérification inclut la configuration globale. Examinez les résultats manuellement.",
    "install": "Depuis le dossier source d’APH, avec Rust et Cargo installés, lancez la commande. Ouvrez ensuite un nouveau terminal et exécutez aph doctor."
  }
}
const locale = document.documentElement.lang.split('-')[0]
const choices = {os, agent, scene}
const params = new URLSearchParams(location.search)
for (const [key, select] of Object.entries(choices)) {
  const value = params.get(key)
  if ([...select.options].some(option => option.value === value)) select.value = value
}

function update() {
  const action = scene.value
  const win = os.value === 'win'
  agent.disabled = ['submodules','install','gate-stop','watch-only','skill-audit','token-save'].includes(action)
  for (const item of agent.options) {
    item.disabled = action === 'research-run' && !binaries[item.value]
  }
  if (agent.selectedOptions[0].disabled) agent.value = 'codex'
  const name = agent.value === 'focus' ? focus : agent.value
  const session = 'aph session --agent ' + name
  const dir = '"./submodules"'
  const commands = {
    snapshot: session + ' --hours 48',
    monitor: session + ' --watch 5',
    submodules: 'aph session --submodules ' + dir + ' --watch 5',
    json: session + ' --watch 5 --count 3 --format json',
    scan: 'aph session scan --agent ' + name + ' --no-secrets --top 5',
    'session-clean': 'aph session leaks --agent ' + name + ' --min-severity high\naph session clean --agent ' + name + ' --mode slim --min-size-mb 100 --keep-tail-mb 4',
    'research-run': 'aph run --guard ./data --mode alert -- ' + binaries[agent.value],
    'watch-only': 'aph watch --guard ./data --mode alert --interval-ms 300',
    'gate-stop': 'aph gate-stop --verify-cmd "cargo test" --assert-conservation "data/raw.csv::data/out.csv" --max-turns 30',
    'token-save': 'aph rules-audit --include-global',
    'skill-audit': 'aph skill-scan --include-global',
    install: win ? 'powershell -ExecutionPolicy Bypass -File .\\scripts\\install.ps1' : 'bash ./scripts/install.sh'
  }
  output.textContent = commands[action]
  note.textContent = hints[locale][action]
  const query = new URLSearchParams()
  for (const [key, select] of Object.entries(choices)) query.set(key, select.value)
  for (const link of document.querySelectorAll('.languages a')) link.search = query
  output.parentElement.classList.remove('changed')
  requestAnimationFrame(() => output.parentElement.classList.add('changed'))
}

for (const select of [os, agent, scene]) select.addEventListener('change', update)
update()
