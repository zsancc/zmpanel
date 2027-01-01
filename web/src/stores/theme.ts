import { defineStore } from 'pinia'
import { ref } from 'vue'

export interface ThemePreset {
  id: string
  name: string
  desc: string
  dark: boolean
  previewBg: string
  previewSurface: string
  previewSidebar: string
}

export interface AccentPreset {
  id: string
  name: string
  color: string
  soft: string
}

export interface FontSizePreset {
  id: 'compact' | 'comfortable' | 'large'
  name: string
  desc: string
  rootPx: string
}

export const THEME_PRESETS: ThemePreset[] = [
  {
    id: 'light',
    name: '极简亮白',
    desc: '通透浅色，日间清爽不割裂',
    dark: false,
    previewBg: '#f3f6fa',
    previewSurface: '#ffffff',
    previewSidebar: '#f8fafc',
  },
  {
    id: 'paper',
    name: '暖灰纸墨',
    desc: '柔和暖米纸感，久看护眼',
    dark: false,
    previewBg: '#f4f0e6',
    previewSurface: '#fcfaf4',
    previewSidebar: '#ece6d8',
  },
  {
    id: 'dark',
    name: '深邃暗黑',
    desc: '石板蓝灰暗色，层次柔和',
    dark: true,
    previewBg: '#0e131b',
    previewSurface: '#151c27',
    previewSidebar: '#111721',
  },
  {
    id: 'aurora',
    name: '极光蓝调',
    desc: '协调深海冷蓝质感',
    dark: true,
    previewBg: '#0c1424',
    previewSurface: '#142038',
    previewSidebar: '#0f192d',
  },
  {
    id: 'forest',
    name: '护眼墨绿',
    desc: '低饱和深林翠绿',
    dark: true,
    previewBg: '#0b1612',
    previewSurface: '#12231d',
    previewSidebar: '#0f1c17',
  },
  {
    id: 'matrix',
    name: '终端极客',
    desc: '克制石墨暗绿风格',
    dark: true,
    previewBg: '#080e0a',
    previewSurface: '#101913',
    previewSidebar: '#0c130f',
  },
]

export const ACCENT_PRESETS: AccentPreset[] = [
  { id: 'emerald', name: '翡翠绿', color: '#10b981', soft: 'rgba(16, 185, 129, 0.14)' },
  { id: 'blue', name: '科技蓝', color: '#3b82f6', soft: 'rgba(59, 130, 246, 0.14)' },
  { id: 'violet', name: '星云紫', color: '#8b5cf6', soft: 'rgba(139, 92, 246, 0.14)' },
  { id: 'amber', name: '琥珀橙', color: '#d97706', soft: 'rgba(217, 119, 6, 0.14)' },
  { id: 'rose', name: '玫瑰红', color: '#e11d48', soft: 'rgba(225, 29, 72, 0.14)' },
  { id: 'cyan', name: '青瓷蓝', color: '#0891b2', soft: 'rgba(8, 145, 178, 0.14)' },
]

export const FONT_SIZE_PRESETS: FontSizePreset[] = [
  { id: 'compact', name: '紧凑', desc: '15px 基准', rootPx: '15px' },
  { id: 'comfortable', name: '标准', desc: '16px 基准（推荐）', rootPx: '16px' },
  { id: 'large', name: '大号', desc: '17.5px 基准（护眼）', rootPx: '17.5px' },
]

export const useThemeStore = defineStore('theme', () => {
  const themeId = ref<string>(localStorage.getItem('zmpanel_theme') || 'dark')
  const accentId = ref<string>(localStorage.getItem('zmpanel_accent') || 'emerald')
  const fontSizeId = ref<FontSizePreset['id']>(
    (localStorage.getItem('zmpanel_font_size') as FontSizePreset['id']) || 'comfortable',
  )

  function apply() {
    document.documentElement.setAttribute('data-theme', themeId.value)
    const accent = ACCENT_PRESETS.find((a) => a.id === accentId.value) || ACCENT_PRESETS[0]
    document.documentElement.style.setProperty('--zm-accent', accent.color)
    document.documentElement.style.setProperty('--zm-accent-soft', accent.soft)
    const fs = FONT_SIZE_PRESETS.find((f) => f.id === fontSizeId.value) || FONT_SIZE_PRESETS[1]
    document.documentElement.style.setProperty('--zm-font-scale', fs.rootPx)
  }

  function setTheme(id: string) {
    themeId.value = id
    localStorage.setItem('zmpanel_theme', id)
    apply()
  }

  function setAccent(id: string) {
    accentId.value = id
    localStorage.setItem('zmpanel_accent', id)
    apply()
  }

  function setFontSize(id: FontSizePreset['id']) {
    fontSizeId.value = id
    localStorage.setItem('zmpanel_font_size', id)
    apply()
  }

  function isDark(): boolean {
    const preset = THEME_PRESETS.find((t) => t.id === themeId.value)
    return preset ? preset.dark : true
  }

  return { themeId, accentId, fontSizeId, apply, setTheme, setAccent, setFontSize, isDark }
})
