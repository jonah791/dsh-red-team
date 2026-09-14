/** dsh-red-team：红队渗透辅助插件
 *  侦察/枚举/指纹/CVE 匹配/敏感路径 —— 8 工具，PTES 流程
 *  仅限授权测试：只用于主人自有/授权/靶场环境，每个工具均声明边界
 */

import type { Context } from '@deepseek-ai/cordis'
import z from '@deepseek-ai/schemastery'
import { defineTool } from '@deepseek-ai/dsh-tools'
import { enumSubdomains, dirBrute, crawlLinks } from './enum.js'
import { techFingerprint, grabBanner, checkSecurityHeaders, probeSensitivePaths, matchCve } from './finger.js'
import { clip, classifyFailure, hitsOf, redTrace, redTraceBoot, redactTarget, traceEnabled } from './trace.js'

export const name = 'dsh-red-team'
export const inject = ['tools'] as const

export interface Config { enabled: boolean }
export const Config = z.object({ enabled: z.boolean().default(true) })

/** 注册的工具名清单（boot 行自报工具面，便于判「线上挂的是哪几个」）。 */
const TOOL_NAMES = [
  'red_subdomain_enum', 'red_dir_brute', 'red_crawl_links', 'red_tech_fingerprint',
  'red_banner_grab', 'red_security_headers', 'red_sensitive_paths', 'red_cve_match',
]

export function apply(ctx: Context, config: Config): void {
  const logger = ctx.logger('red-team')
  const reg = (tool: any) => ctx.tools.register(defineTool(tool as any))
  redTraceBoot({ enabled: config.enabled, tools: TOOL_NAMES })
  /**
   * 扫描收口（**唯一落笔点**，S4 证据层）：包住「打网络 → 解析 → 过滤」内层函数，
   * 落 `scan/start` → `scan/end`|`scan/error` 两行（工具名/目标/命中数/过滤依据/耗时/失败分类）。
   * 返回语义与原先完全一致（成功 `{ok:true,value}` / 失败 `{ok:false,error}`）——
   * 观测失败只影响轨迹（`redTrace` 吞错返回 bool），绝不影响工具结果。
   */
  const safe = async <T>(tool: string, target: string, fn: () => Promise<T>): Promise<{ ok: true; value: T } | { ok: false; error: string }> => {
    const startedAtMs = Date.now()
    const traced = traceEnabled()
    const safeTarget = traced ? redactTarget(target) : ''
    if (traced) redTrace({ phase: 'scan/start', tool, target: safeTarget, durationMs: 0 })
    try {
      const value = await fn()
      if (traced) {
        redTrace({
          phase: 'scan/end', tool, target: safeTarget,
          durationMs: Math.max(0, Date.now() - startedAtMs), ...hitsOf(value),
        })
      }
      return { ok: true, value }
    }
    catch (e: any) {
      const text = String(e?.message ?? e)
      if (traced) {
        redTrace({
          phase: 'scan/error', tool, target: safeTarget,
          durationMs: Math.max(0, Date.now() - startedAtMs),
          failure: classifyFailure(text), error: clip(text, 200),
        })
      }
      return { ok: false, error: text }
    }
  }
  const baseProps: Record<string, any> = {
    ok: { type: 'boolean', required: true }, error: { type: 'string' }, note: { type: 'string' },
  }

  /* ── 1 · red_subdomain_enum：子域名枚举（侦察） ── */
  reg({
    name: 'red_subdomain_enum',
    description: '子域名枚举（crt.sh 证书透明日志反查）。侦察用，仅限授权测试。',
    parameters: {
      domain: { type: 'string', required: true, description: '目标域名' },
      limit: { type: 'number', description: '条数上限（默认 30）' },
    },
    output: {
      schema: {
        type: 'object', additionalProperties: false,
        properties: { ...baseProps, domain: { type: 'string' }, results: { type: 'array', items: { type: 'object', additionalProperties: true } } },
      },
      render: (_a: any, v: any) => {
        if (!v.ok) return [{ type: 'text', text: v.error ?? '枚举失败' }]
        if (!v.results?.length) return [{ type: 'text', text: `未发现 ${v.domain} 的子域` }]
        return [{ type: 'text', text: `${v.domain} 子域 ${v.results.length} 个:\n` + v.results.map((r: any) => `  ${r.sub}`).join('\n') }]
      },
    },
    async execute(args: any) {
      const d = String(args.domain ?? '').trim().toLowerCase()
      if (!d || !/^[a-z0-9.-]+$/.test(d)) return { ok: false, error: 'domain 格式无效' }
      const r = await safe('red_subdomain_enum', d, () => enumSubdomains(d, Number(args.limit ?? 30)))
      if (!r.ok) return { ok: false, error: r.error }
      return { ok: true, domain: d, results: r.value.names.map((sub) => ({ sub })) }
    },
  })

  /* ── 2 · red_dir_brute：目录枚举（枚举） ── */
  reg({
    name: 'red_dir_brute',
    description: 'Web 目录/文件枚举：内置常见字典探测，非 404 视为存在（状态码/大小）。枚举攻击面，仅限授权测试。',
    parameters: {
      url: { type: 'string', required: true, description: '目标 URL（如 http://192.168.1.10/）' },
      extra: { type: 'array', items: { type: 'string' }, description: '追加自定义路径（可选）' },
      timeout: { type: 'number', description: '单请求超时 ms（默认 8000）' },
    },
    output: {
      schema: {
        type: 'object', additionalProperties: false,
        properties: { ...baseProps, results: { type: 'array', items: { type: 'object', additionalProperties: true } } },
      },
      render: (_a: any, v: any) => {
        if (!v.ok) return [{ type: 'text', text: v.error ?? '枚举失败' }]
        if (!v.results?.length) return [{ type: 'text', text: '未发现有效路径（全 404）' }]
        return [{ type: 'text', text: `发现 ${v.results.length} 个路径:\n` + v.results.map((r: any) =>
          `  [${r.status}] /${r.path} (${r.size} B)`).join('\n') }]
      },
    },
    async execute(args: any) {
      const url = String(args.url ?? '')
      if (!/^https?:\/\//i.test(url)) return { ok: false, error: 'url 必须是 http(s):// 开头' }
      const r = await safe('red_dir_brute', url, () => dirBrute(url, args.extra, Number(args.timeout ?? 8000)))
      if (!r.ok) return { ok: false, error: r.error }
      return { ok: true, results: r.value.results }
    },
  })

  /* ── 3 · red_crawl_links：链接爬取（发现隐藏端点） ── */
  reg({
    name: 'red_crawl_links',
    description: '页面链接爬取：提取页面内 href/src/action 链接（同域去重），发现隐藏端点/后台入口。仅限授权测试。',
    parameters: {
      url: { type: 'string', required: true, description: '目标 URL' },
      maxLinks: { type: 'number', description: '链接条数上限（默认 50）' },
    },
    output: {
      schema: {
        type: 'object', additionalProperties: false,
        properties: { ...baseProps, page: { type: 'object', additionalProperties: true }, links: { type: 'array', items: { type: 'object', additionalProperties: true } } },
      },
      render: (_a: any, v: any) => {
        if (!v.ok) return [{ type: 'text', text: v.error ?? '爬取失败' }]
        const p = v.page ?? {}
        if (!v.links?.length) return [{ type: 'text', text: `页面「${p.title}」无同域链接（HTTP ${p.status}）` }]
        return [{ type: 'text', text: `页面「${p.title}」（HTTP ${p.status}）提取 ${v.links.length} 个链接:\n` + v.links.map((l: any) => `  [${l.source}] ${l.url}`).join('\n') }]
      },
    },
    async execute(args: any) {
      const url = String(args.url ?? '')
      if (!/^https?:\/\//i.test(url)) return { ok: false, error: 'url 必须是 http(s):// 开头' }
      const r = await safe('red_crawl_links', url, () => crawlLinks(url, Number(args.maxLinks ?? 50)))
      if (!r.ok) return { ok: false, error: r.error }
      return { ok: true, page: r.value.page, links: r.value.links }
    },
  })

  /* ── 4 · red_tech_fingerprint：技术栈指纹（枚举） ── */
  reg({
    name: 'red_tech_fingerprint',
    description: 'Web 技术栈指纹：响应头（Server/X-Powered-By）+ 页面特征识别框架（WordPress/Django/Spring/React 等）。识别目标技术栈，仅限授权测试。',
    parameters: { url: { type: 'string', required: true, description: '目标 URL' } },
    output: {
      schema: {
        type: 'object', additionalProperties: false,
        properties: { ...baseProps, fp: { type: 'object', additionalProperties: true } },
      },
      render: (_a: any, v: any) => {
        if (!v.ok) return [{ type: 'text', text: v.error ?? '指纹识别失败' }]
        const f = v.fp ?? {}
        return [{ type: 'text', text: [
          `URL: ${f.url} (HTTP ${f.status})`,
          `Server: ${f.server || '-'}   X-Powered-By: ${f.poweredBy || '-'}`,
          `识别: ${f.marks?.length ? f.marks.join(', ') : '未识别'}`,
        ].join('\n') }]
      },
    },
    async execute(args: any) {
      const url = String(args.url ?? '')
      if (!/^https?:\/\//i.test(url)) return { ok: false, error: 'url 必须是 http(s):// 开头' }
      const r = await safe('red_tech_fingerprint', url, () => techFingerprint(url))
      if (!r.ok) return { ok: false, error: r.error }
      return { ok: true, fp: r.value }
    },
  })

  /* ── 5 · red_banner_grab：banner 抓取（服务版本） ── */
  reg({
    name: 'red_banner_grab',
    description: '服务 banner 抓取：TCP 连接读取服务标识（识别端口背后的服务/版本）。服务枚举，仅限授权测试。',
    parameters: {
      host: { type: 'string', required: true, description: '目标主机' },
      port: { type: 'number', required: true, description: '目标端口' },
    },
    output: {
      schema: {
        type: 'object', additionalProperties: false,
        properties: { ...baseProps, host: { type: 'string' }, port: { type: 'number' }, banner: { type: 'string' } },
      },
      render: (_a: any, v: any) => {
        if (!v.ok) return [{ type: 'text', text: v.error ?? '抓取失败' }]
        return [{ type: 'text', text: `端口 ${v.port} banner:\n${v.banner || '(无 banner，可能需交互或非文本协议)'}` }]
      },
    },
    async execute(args: any) {
      const host = String(args.host ?? '')
      const port = Number(args.port)
      if (!host) return { ok: false, error: 'host 必填' }
      if (!port || port < 1 || port > 65535) return { ok: false, error: 'port 无效' }
      const r = await safe('red_banner_grab', `${host}:${String(port)}`, () => grabBanner(host, port))
      if (!r.ok) return { ok: false, error: `${host}:${port} banner 抓取失败（可能端口关闭或无 banner）` }
      return { ok: true, host, port, banner: r.value }
    },
  })

  /* ── 6 · red_security_headers：安全头检测（Web 攻击面） ── */
  reg({
    name: 'red_security_headers',
    description: 'Web 安全响应头检测：缺失 HSTS/CSP/X-Frame-Options 等 = 攻击面（XSS/点击劫持/降级）。评估目标防御配置，仅限授权测试。',
    parameters: { url: { type: 'string', required: true, description: '目标 URL' } },
    output: {
      schema: {
        type: 'object', additionalProperties: false,
        properties: { ...baseProps, result: { type: 'object', additionalProperties: true } },
      },
      render: (_a: any, v: any) => {
        if (!v.ok) return [{ type: 'text', text: v.error ?? '检测失败' }]
        const r = v.result ?? {}
        return [{ type: 'text', text: [
          `目标: ${r.url}`,
          `已配置 (${r.present?.length ?? 0}):\n  ${(r.present ?? []).join('\n  ') || '-'}`,
          `缺失 (${r.missing?.length ?? 0}):\n  ${(r.missing ?? []).join('\n  ') || '-'}`,
        ].join('\n') }]
      },
    },
    async execute(args: any) {
      const url = String(args.url ?? '')
      if (!/^https?:\/\//i.test(url)) return { ok: false, error: 'url 必须是 http(s):// 开头' }
      const r = await safe('red_security_headers', url, () => checkSecurityHeaders(url))
      if (!r.ok) return { ok: false, error: r.error }
      return { ok: true, result: r.value }
    },
  })

  /* ── 7 · red_sensitive_paths：敏感路径探测（配置泄露） ── */
  reg({
    name: 'red_sensitive_paths',
    description: '敏感路径探测：.git 仓库泄露 / .env 配置 / phpinfo / 备份文件 / 管理后台。识别配置泄露与后台暴露，仅限授权测试。',
    parameters: { url: { type: 'string', required: true, description: '目标 URL（如 http://192.168.1.10/）' } },
    output: {
      schema: {
        type: 'object', additionalProperties: false,
        properties: { ...baseProps, results: { type: 'array', items: { type: 'object', additionalProperties: true } } },
      },
      render: (_a: any, v: any) => {
        if (!v.ok) return [{ type: 'text', text: v.error ?? '探测失败' }]
        if (!v.results?.length) return [{ type: 'text', text: '未发现敏感路径暴露' }]
        return [{ type: 'text', text: `发现 ${v.results.length} 个敏感路径:\n` + v.results.map((r: any) =>
          `  [${r.status}] /${r.path} — ${r.note}`).join('\n') }]
      },
    },
    async execute(args: any) {
      const url = String(args.url ?? '')
      if (!/^https?:\/\//i.test(url)) return { ok: false, error: 'url 必须是 http(s):// 开头' }
      const r = await safe('red_sensitive_paths', url, () => probeSensitivePaths(url))
      if (!r.ok) return { ok: false, error: r.error }
      return { ok: true, results: r.value }
    },
  })

  /* ── 8 · red_cve_match：软件版本 CVE 匹配（攻击面视角） ── */
  reg({
    name: 'red_cve_match',
    description: 'CVE 匹配：按软件+版本查已知漏洞（NVD），按 CVSS 排序并标注可获取的 exploit 参考。攻击面评估，仅限授权测试。',
    parameters: {
      software: { type: 'string', required: true, description: '软件名（如 nginx）' },
      version: { type: 'string', description: '版本号（如 1.22.0，可选）' },
      limit: { type: 'number', description: '条数上限（默认 8）' },
    },
    output: {
      schema: {
        type: 'object', additionalProperties: false,
        properties: { ...baseProps, results: { type: 'array', items: { type: 'object', additionalProperties: true } } },
      },
      render: (_a: any, v: any) => {
        if (!v.ok) return [{ type: 'text', text: v.error ?? '查询失败' }]
        if (!v.results?.length) return [{ type: 'text', text: '未找到匹配 CVE' }]
        return [{ type: 'text', text: v.results.map((c: any) =>
          `[${c.id}] CVSS ${c.cvss ?? 'N/A'} ${c.severity}${c.exploitRef ? ' ⚠有exploit参考' : ''}\n   ${c.description}`).join('\n') }]
      },
    },
    async execute(args: any) {
      const software = String(args.software)
      const version = String(args.version ?? '')
      const r = await safe('red_cve_match', `${software} ${version}`.trim(), () => matchCve(software, version, Number(args.limit ?? 8)))
      if (!r.ok) return { ok: false, error: r.error }
      return { ok: true, results: r.value }
    },
  })

  if (config.enabled) {
    logger.info('红队工具面就绪（8 工具，仅限授权测试）')
  }
}
