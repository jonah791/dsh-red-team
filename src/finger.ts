/** 红队指纹/探测：技术栈指纹、banner 抓取、安全头检测、敏感路径探测、CVE 匹配——仅限授权测试 */

import { connect } from 'node:net'

/** 技术栈指纹：响应头 + 页面特征（常见框架标记） */
const FRAMEWORK_MARKS: [string, RegExp][] = [
  ['WordPress', /wp-content|wp-includes|wordpress/i],
  ['Drupal', /drupal|sites\/default/i],
  ['Joomla', /joomla|com_content/i],
  ['Laravel', /laravel|XSRF-TOKEN/i],
  ['Django', /django|csrftoken|__admin/i],
  ['Spring', /spring|JSESSIONID/i],
  ['ASP.NET', /asp\.net|__VIEWSTATE|X-AspNet-Version/i],
  ['PHP', /php|PHPSESSID|X-Powered-By:\s*PHP/i],
  ['Node.js/Express', /express|connect\.sid|x-recruiting|access-control-allow-origin:\s*\*/i],
  ['OWASP Juice Shop', /x-recruiting|owasp juice shop|juice-shop/i],
  ['Ruby on Rails', /rails|_rails_session/i],
  ['React', /react|_next\/static/i],
  ['Vue.js', /vue|__NUXT__/i],
  ['Nginx', /nginx/i],
  ['Apache', /apache/i],
  ['IIS', /microsoft-iis/i],
  ['Tomcat', /tomcat|JSESSIONID/i],
  ['GitLab', /gitlab/i],
  ['Jenkins', /jenkins/i],
]

export async function techFingerprint(targetUrl: string): Promise<{
  url: string; status: number; headers: Record<string, string>; marks: string[]; server: string; poweredBy: string
}> {
  const res = await fetch(targetUrl, {
    redirect: 'follow',
    headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
    signal: AbortSignal.timeout(15000),
  })
  const html = (await res.text()).slice(0, 50000)
  const headers: Record<string, string> = {}
  res.headers.forEach((v, k) => { headers[k] = v })
  const server = headers['server'] ?? ''
  const poweredBy = headers['x-powered-by'] ?? ''
  const marks = FRAMEWORK_MARKS.filter(([, re]) => re.test(`${headers['x-powered-by'] ?? ''} ${headers['server'] ?? ''} ${html.slice(0, 20000)}`)).map(([n]) => n)
  return { url: res.url || targetUrl, status: res.status, headers, marks, server, poweredBy }
}

/** Banner 抓取：TCP 连接读取服务 banner（端口服务版本识别） */
export async function grabBanner(host: string, port: number, timeoutMs = 5000): Promise<string> {
  return new Promise((resolve, reject) => {
    const sock = connect({ host, port, timeout: timeoutMs })
    const chunks: Buffer[] = []
    const done = (err?: Error) => {
      sock.destroy()
      if (err) reject(err)
      else resolve(Buffer.concat(chunks).toString('utf8').replace(/[\r\n]+$/, '').slice(0, 300))
    }
    sock.setTimeout(timeoutMs)
    sock.once('connect', () => {
      // 发送常见探测
      try { sock.write('HEAD / HTTP/1.0\r\n\r\n') } catch { /* ignore */ }
    })
    sock.on('data', (d) => { chunks.push(d) })
    sock.once('timeout', () => done())
    sock.once('error', (e) => done(e))
    sock.once('close', () => done())
  })
}

/** 安全头检查：缺失的安全响应头 = Web 攻击面 */
const SEC_HEADERS = [
  ['strict-transport-security', 'HSTS（防降级）'],
  ['content-security-policy', 'CSP（防 XSS/注入）'],
  ['x-frame-options', '点击劫持防护'],
  ['x-content-type-options', 'MIME 嗅探防护'],
  ['x-xss-protection', 'XSS 过滤器'],
  ['referrer-policy', 'Referrer 泄露防护'],
  ['permissions-policy', '权限策略'],
] as const

export async function checkSecurityHeaders(targetUrl: string): Promise<{
  url: string; present: string[]; missing: string[]
}> {
  const res = await fetch(targetUrl, {
    redirect: 'follow',
    headers: { 'User-Agent': 'Mozilla/5.0' },
    signal: AbortSignal.timeout(15000),
  })
  const present: string[] = []
  const missing: string[] = []
  for (const [h, why] of SEC_HEADERS) {
    if (res.headers.get(h)) present.push(`${h} (${why})`)
    else missing.push(`${h} (${why})`)
  }
  return { url: res.url || targetUrl, present, missing }
}

/** 敏感路径探测：配置文件/版本控制/管理后台泄露 */
const SENSITIVE_PATHS = [
  '.git/HEAD', '.git/config', '.env', '.env.local', 'config.php', 'web.config',
  '.htaccess', 'backup.zip', 'backup.sql', 'db.sql', 'dump.sql', 'admin.php',
  'phpinfo.php', 'server-status', 'robots.txt', 'sitemap.xml', 'wp-config.php.bak',
]

export async function probeSensitivePaths(baseUrl: string): Promise<{ path: string; status: number; note: string }[]> {
  const base = baseUrl.replace(/\/+$/, '')
  const results: { path: string; status: number; note: string }[] = []
  for (const p of SENSITIVE_PATHS) {
    try {
      const ctrl = new AbortController()
      const timer = setTimeout(() => ctrl.abort(), 8000)
      const res = await fetch(`${base}/${p}`, {
        redirect: 'manual',
        signal: ctrl.signal,
        headers: { 'User-Agent': 'Mozilla/5.0' },
      })
      clearTimeout(timer)
      if (res.status === 200) {
        const body = (await res.text()).slice(0, 200)
        let note = '存在'
        if (p.includes('.git') && body.startsWith('ref:')) note = 'Git 仓库泄露!'
        if (p.includes('.env') && /KEY|SECRET|PASS|TOKEN/i.test(body)) note = '环境变量疑似泄露!'
        if (p.includes('phpinfo')) note = 'PHPINFO 暴露!'
        if (p === 'robots.txt') note = 'robots.txt（可能泄露路径）'
        results.push({ path: p, status: res.status, note })
      }
    } catch { /* 跳过超时 */ }
  }
  return results
}

/** CVE 匹配：软件+版本精确匹配（攻击面视角，标注可利用风险） */
export async function matchCve(software: string, version: string, limit = 8): Promise<{
  id: string; cvss: number | null; severity: string; description: string; exploitRef: boolean
}[]> {
  const kw = version ? `${software} ${version}` : software
  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(kw)}&resultsPerPage=${Math.min(limit, 20)}`
  const res = await fetch(url, { signal: AbortSignal.timeout(20000) })
  if (!res.ok) throw new Error(`NVD API HTTP ${res.status}`)
  const data = await res.json() as { vulnerabilities?: { cve: any }[] }
  const cves = (data.vulnerabilities ?? []).map((v) => {
    const c = v.cve
    const cvss = c.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ?? c.metrics?.cvssMetricV2?.[0]?.cvssData?.baseScore ?? null
    const severity = c.metrics?.cvssMetricV31?.[0]?.cvssData?.baseSeverity ?? c.metrics?.cvssMetricV2?.[0]?.baseSeverity ?? 'UNKNOWN'
    const desc = c.descriptions?.find((d: any) => d.lang === 'en')?.value ?? ''
    const exploitRef = (c.references ?? []).some((r: any) => /exploit|metasploit|github|poc/i.test(r.url ?? ''))
    return {
      id: c.id,
      cvss,
      severity,
      description: desc.slice(0, 250),
      exploitRef,
    }
  })
  return cves.sort((a, b) => (b.cvss ?? 0) - (a.cvss ?? 0)).slice(0, limit)
}
