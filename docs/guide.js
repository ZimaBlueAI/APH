const lang = document.documentElement.lang.split('-')[0]
const labels = {
  zh: {copied:'已复制', manual:'请手动复制', matches:n=>'找到 ' + n + ' 个章节', empty:'没有匹配章节，按 Esc 清空。'},
  en: {copied:'Copied', manual:'Copy selection', matches:n=>n === 1 ? '1 section' : n + ' sections', empty:'No matches. Press Esc to clear.'},
  fr: {copied:'Copié', manual:'Copier la sélection', matches:n=>n + (n === 1 ? ' section' : ' sections'), empty:'Aucun résultat. Appuyez sur Échap pour effacer.'},
}[lang]

// Each translation uses the same anchor IDs. Share the current section
// and builder choices in the URL without storing anything in the browser.
function languageLinks() {
  for (const link of document.querySelectorAll('.languages a')) {
    link.hash = location.hash
    if (!document.getElementById('builder-out')) link.search = location.search
  }
}
languageLinks()
window.addEventListener('hashchange', languageLinks)

// No network or storage. Works from an installed file:// tree.
for (const table of document.querySelectorAll('table')) {
  const wrap = document.createElement('div')
  wrap.className = 'table-scroll'
  wrap.tabIndex = 0
  wrap.setAttribute('role', 'region')
  wrap.setAttribute('aria-label', table.closest('section').querySelector('h2').textContent)
  table.before(wrap)
  wrap.append(table)
}

for (const button of document.querySelectorAll('.copy-btn')) {
  const label = button.textContent
  button.setAttribute('aria-live', 'polite')
  let timer
  button.addEventListener('click', async () => {
    const code = button.closest('.code-wrap').querySelector('pre')
    clearTimeout(timer)
    try {
      await navigator.clipboard.writeText(code.textContent)
      button.textContent = labels.copied
    } catch {
      const range = document.createRange()
      range.selectNodeContents(code)
      const selection = window.getSelection()
      selection.removeAllRanges()
      selection.addRange(range)
      button.textContent = labels.manual
    }
    timer = setTimeout(() => { button.textContent = label }, 2000)
  })
}

for (const tabs of document.querySelectorAll('.tabs')) {
  const buttons = tabs.querySelectorAll('button')
  const panels = document.querySelectorAll('.tab-panel[data-tab-group="' + tabs.dataset.tabGroup + '"]')
  for (const button of buttons) {
    button.setAttribute('aria-pressed', button.classList.contains('active'))
    button.addEventListener('click', () => {
      buttons.forEach(b => {
        b.setAttribute('aria-pressed', b === button)
        b.classList.toggle('active', b === button)
      })
      panels.forEach(p => p.classList.toggle('active', p.dataset.tab === button.dataset.tab))
    })
  }
}

const fold = text => text.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '')
const filter = document.querySelector('.search')
if (filter) {
  const status = document.getElementById('results')
  const items = [...document.querySelectorAll('.toc a')].map(link => {
    const section = document.querySelector(link.hash)
    return {link, section, text: fold(link.textContent + ' ' + section.textContent)}
  })
  function search() {
    const query = fold(filter.value.trim())
    let count = 0
    for (const {link, section, text} of items) {
      const match = text.includes(query)
      link.parentElement.hidden = section.hidden = !match
      if (match) {
        count++
        const panel = query && [...section.querySelectorAll('.tab-panel')].find(p => p.textContent.toLowerCase().includes(query))
        if (panel) document.querySelector('.tab-btn[data-tab="' + panel.dataset.tab + '"]').click()
      }
    }
    status.textContent = query ? (count ? labels.matches(count) : labels.empty) : ''
    if (filter.getBoundingClientRect().top > 0 && scrollY > 150) window.scrollTo(0, 0)
  }
  filter.addEventListener('input', search)
  filter.addEventListener('keydown', e => {
    if (e.key === 'Escape') { filter.value = ''; search() }
    if (e.key === 'Enter') items.find(i => !i.section.hidden)?.link.click()
  })
  function navigate() {
    if (items.some(i => i.link.hash === location.hash && i.section.hidden)) {
      filter.value = ''
      search()
      document.getElementById(location.hash.slice(1))?.scrollIntoView()
    }
    for (const {link} of items) {
      if (link.hash === location.hash) link.setAttribute('aria-current', 'location')
      else link.removeAttribute('aria-current')
    }
  }
  window.addEventListener('hashchange', navigate)
  navigate()
}
