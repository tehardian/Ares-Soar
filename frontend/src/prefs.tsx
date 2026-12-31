import { useSyncExternalStore } from 'react'
import { Languages, Moon, Sun } from 'lucide-react'
import { lang, setLang, tr, type Lang } from './i18n'
import { Button, Card, field, label } from './ui'

/** Dark is the default. index.html applies the saved theme before the first paint. */
type Theme = 'dark' | 'light'
const listeners = new Set<() => void>()
const current = (): Theme => (document.documentElement.dataset.theme === 'light' ? 'light' : 'dark')

function setTheme(t: Theme) {
  document.documentElement.dataset.theme = t
  try {
    localStorage.setItem('ares.theme', t)
  } catch {
    // storage blocked: the theme still applies until the page is reloaded
  }
  listeners.forEach((f) => f())
}
const useTheme = () =>
  useSyncExternalStore((f) => {
    listeners.add(f)
    return () => listeners.delete(f)
  }, current)

/** Quick switches for the top bar. Each shows what a click changes to, not the current state. */
export function PrefButtons() {
  const theme = useTheme()
  const themeLabel = theme === 'dark' ? tr('Switch to light theme') : tr('Switch to dark theme')
  // Named in the language it switches to, for someone who can't read the current one.
  const other = lang === 'en' ? 'Ganti ke Bahasa Indonesia' : 'Switch to English'
  return (
    <div className="flex items-center">
      <Button type="button" variant="ghost" className="gap-1.5! px-2!" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')} aria-label={themeLabel} title={themeLabel}>
        {theme === 'dark' ? <Sun aria-hidden /> : <Moon aria-hidden />} <span className="text-xs">{theme === 'dark' ? tr('Light') : tr('Dark')}</span>
      </Button>
      <Button type="button" variant="ghost" className="gap-1.5! px-2!" onClick={() => setLang(lang === 'en' ? 'id' : 'en')} aria-label={other} title={other}>
        <Languages aria-hidden /> <span className="text-xs">{lang === 'en' ? 'Indonesia' : 'English'}</span>
      </Button>
    </div>
  )
}

export function Appearance() {
  const theme = useTheme()
  return (
    <Card title={tr('Appearance')}>
      <div className="grid max-w-sm gap-3 sm:grid-cols-2">
        <label>
          <span className={label}>{tr('Theme')}</span>
          <select className={field} value={theme} onChange={(e) => setTheme(e.target.value as Theme)}>
            <option value="dark">{tr('Dark')}</option>
            <option value="light">{tr('Light')}</option>
          </select>
        </label>
        <label>
          <span className={label}>{tr('Language')}</span>
          <select className={field} value={lang} onChange={(e) => setLang(e.target.value as Lang)}>
            <option value="en">English</option>
            <option value="id">Bahasa Indonesia</option>
          </select>
        </label>
      </div>
      <p className="mt-2 text-xs text-ink-2">{tr('Saved in this browser only.')} {tr('Changing the language reloads the page.')}</p>
    </Card>
  )
}
