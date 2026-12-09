/**
 * Cross-context clipboard copy helper.
 * Works reliably on HTTPS, self-signed HTTPS, and plain HTTP (via execCommand fallback)
 * without throwing when `navigator.clipboard` is unavailable.
 */
export async function copyTextToClipboard(text: string): Promise<boolean> {
  if (!text) return false

  if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      // Fall through to legacy textarea copy fallback
    }
  }

  try {
    const ta = document.createElement('textarea')
    ta.value = text
    ta.setAttribute('readonly', '')
    ta.style.position = 'fixed'
    ta.style.top = '-9999px'
    ta.style.left = '-9999px'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.focus()
    ta.select()
    ta.setSelectionRange(0, text.length)
    const ok = document.execCommand('copy')
    document.body.removeChild(ta)
    return ok
  } catch {
    return false
  }
}

export async function readTextFromClipboard(): Promise<{ ok: boolean; text: string; reason?: string }> {
  if (typeof navigator === 'undefined' || !navigator.clipboard || typeof navigator.clipboard.readText !== 'function') {
    return {
      ok: false,
      text: '',
      reason: '当前连接环境不支持按钮/右键主动读取剪贴板，请直接按 Ctrl+V 粘贴',
    }
  }
  try {
    const text = await navigator.clipboard.readText()
    return { ok: true, text }
  } catch {
    return {
      ok: false,
      text: '',
      reason: '浏览器未授予剪贴板读取权限，请直接按 Ctrl+V 粘贴（或在地址栏允许剪贴板权限）',
    }
  }
}
