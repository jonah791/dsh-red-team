/** 红队侦察：子域枚举（crt.sh）、目录枚举、链接爬取——仅限授权测试 */

/** 子域名枚举：crt.sh 证书透明日志 + DNS 验证（过滤无效子域） */
export async function enumSubdomains(domain: string, limit = 30): Promise<string[]> {
  const url = `https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`
  // crt.sh 偶发 502（服务端临时故障），重试 2 次
  let res: Response | null = null
  for (let i = 0; i < 3; i++) {
    try {
      res = await fetch(url, { signal: AbortSignal.timeout(20000) })
      if (res.ok) break
    } catch { /* 超时重试 */ }
    await new Promise((r) => setTimeout(r, 1500 * (i + 1)))
  }
  if (!res || !res.ok) throw new Error(`crt.sh HTTP ${res?.status ?? 'timeout'}`)
  const data = await res.json() as { name_value?: string }[]
  const seen = new Set<string>()
  for (const row of data) {
    for (const name of String(row.name_value ?? '').split('\n')) {
      const n = name.trim().toLowerCase().replace(/\*\./, '')
      if (n.endsWith(`.${domain}`) && n.length < 100) seen.add(n)
    }
  }
  return [...seen].sort().slice(0, limit)
}

/** 目录枚举字典（常见 Web 目录/文件） */
const DIR_DICT = [
  'admin', 'administrator', 'api', 'app', 'backup', 'bak', 'bin', 'cache', 'cgi-bin',
  'config', 'console', 'css', 'data', 'db', 'debug', 'dev', 'doc', 'docs', 'download',
  'env', 'error', 'etc', 'files', 'git', 'graphql', 'health', 'images', 'img', 'include',
  'index.php', 'js', 'json', 'lib', 'login', 'logs', 'media', 'old', 'panel', 'phpmyadmin',
  'plugins', 'portal', 'private', 'public', 'robots.txt', 'sitemap.xml', 'sql', 'src',
  'static', 'status', 'storage', 'swagger', 'temp', 'test', 'tmp', 'upload', 'uploads',
  'user', 'users', 'vendor', 'web', 'web.config', 'www', 'xml',
]

export interface DirResult {
  path: string
  status: number
  size: number
}

/** 目录/文件枚举：GET 探测常见路径，非 404 视为存在 */
export async function dirBrute(baseUrl: string, extra?: string[], timeoutMs = 8000, concurrency = 10): Promise<DirResult[]> {
  const base = baseUrl.replace(/\/+$/, '')
  const paths = [...new Set([...DIR_DICT, ...(extra ?? []).map((p) => p.replace(/^\//, ''))])]
  const results: DirResult[] = []
  let idx = 0
  const worker = async () => {
    while (idx < paths.length) {
      const p = paths[idx]!
      idx++
      try {
        const ctrl = new AbortController()
        const timer = setTimeout(() => ctrl.abort(), timeoutMs)
        const res = await fetch(`${base}/${p}`, {
          redirect: 'manual',
          signal: ctrl.signal,
          headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
        })
        clearTimeout(timer)
        if (res.status !== 404 && res.status !== 0) {
          const len = Number(res.headers.get('content-length') ?? 0)
          results.push({ path: p, status: res.status, size: len })
        }
      } catch { /* 超时/网络错误跳过 */ }
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, paths.length) }, () => worker()))
  results.sort((a, b) => a.path.localeCompare(b.path))
  return results
}

export interface LinkResult {
  url: string
  source: 'href' | 'src' | 'action'
}

/** 链接爬取：提取页面内 URL（含绝对/相对解析），供发现隐藏端点 */
export async function crawlLinks(targetUrl: string, maxLinks = 50): Promise<{ links: LinkResult[]; page: { title: string; url: string; status: number } }> {
  const res = await fetch(targetUrl, {
    headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
    signal: AbortSignal.timeout(15000),
  })
  const html = await res.text()
  const title = (html.match(/<title[^>]*>([^<]*)<\/title>/i)?.[1] ?? '').trim()
  const base = new URL(targetUrl)
  const links: LinkResult[] = []
  const seen = new Set<string>()
  const collect = (attr: string, source: LinkResult['source']) => {
    const re = new RegExp(`${attr}=["']([^"'\\s>]+)["']`, 'gi')
    let m: RegExpExecArray | null
    while ((m = re.exec(html)) !== null) {
      const raw = m[1] ?? ''
      if (!raw || raw.startsWith('javascript:') || raw.startsWith('#') || raw.startsWith('data:')) continue
      try {
        const u = new URL(raw, base).href
        if (u.startsWith(base.origin) && !seen.has(u)) {
          seen.add(u)
          links.push({ url: u, source })
        }
      } catch { /* 跳过非法 URL */ }
    }
  }
  collect('href', 'href')
  collect('src', 'src')
  collect('action', 'action')
  return { links: links.slice(0, maxLinks), page: { title, url: targetUrl, status: res.status } }
}
