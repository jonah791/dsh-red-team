# 语义文档：dsh-red-team（红队侦察 · 8 工具 · 仅限授权测试）

> 能力名：`dsh-red-team` · 主副本路径：`self-plugins/dsh-red-team/docs/semantic.md`
> 实现落点：`self-plugins/dsh-red-team/src/index.ts`（+ `src/enum.ts`、`src/finger.ts`）
> 版本：v0.1.1（package.json） · 2026-09-14 · 作者：爱丽丝 · 状态：**draft**
> 开发方式：语义文档优先（先写清「是什么/什么关系/怎么裁决」，再让实现逼近，最后用实践回修）

---

## 1 · 定位与反定位

**定位**：给我一只「侦察之手」——8 个 `red_*` 工具覆盖 PTES 流程的**侦察/枚举/指纹/攻击面评估**段：
子域枚举、目录枚举、链接爬取、技术栈指纹、banner 抓取、安全头检测、敏感路径探测、CVE 匹配（全 Node 原生 `fetch`/`net`，零 npm 运行时依赖）。

**反定位（本文不管什么）**：
- 不管**利用/武器化**（exploit 载荷、getshell、横向移动）——那是 `dsh-exploit-kit`；本插件**不含破坏性载荷**
- 不管**靶场编排**（起服务、拉镜像、靶场题库）——那是 `dsh-cyber-range`
- 不管**防御加固**（写策略、打补丁、清暴露面）——那是 `dsh-blue-team`
- **不是**授权系统：本插件**无法**校验目标是否获授权（能力 ≠ 沙箱）；也**不是**扫描器本体（无并发调度、无结果库、无存活指纹库，每次调用即一次独立探测）。

## 2 · 术语表

| 术语 | 含义 |
|------|------|
| PTES 段 | 本插件只覆盖 Planning 之外的侦察（Reconnaissance）/枚举（Enumeration）/漏洞评估（Vuln Assessment）三段 |
| 内置字典 | `enum.ts:DIR_DICT`——**63** 条常见 Web 目录/文件名；`extra` 参数可追加 |
| 敏感路径表 | `finger.ts:SENSITIVE_PATHS`——**17** 条配置泄露/版本控制/后台路径 |
| 框架指纹 | `finger.ts:FRAMEWORK_MARKS`——**19** 组「名称 → 正则」特征，扫 `x-powered-by` + `server` + 正文前 20000 字符 |
| 安全头表 | `finger.ts:SEC_HEADERS`——**7** 个安全响应头（HSTS/CSP/X-Frame-Options/MIME/XXP/Referrer/Permissions） |
| 存在判据 | 目录枚举：`status !== 404 && status !== 0`；敏感路径：**仅 `status === 200`** |
| CVSS | NVD 的 `cvssMetricV31`，缺则回落 `cvssMetricV2`；无则 `null` + severity `UNKNOWN` |

## 3 · 概念模型

```
cordis 组合(.dsh/profiles/web/cordis.patch.yml)
   └─ agent-red-team → apply(ctx, config)                [src/index.ts:18]
        ├─ safe() 异常 → {ok:false,error}；baseProps{ok,error,note}  [index.ts:21,25]
        └─ reg() ×8 → ctx.tools.register(defineTool)      [src/index.ts:20]
                          │
   我(模型) 调 red_* ────► execute(args)
        ├─ 输入校验（域名正则 / http(s) 前缀 / 端口范围）
        └─ 委派纯模块函数
              ├─ enum.ts : enumSubdomains(crt.sh) / dirBrute(并发 10) / crawlLinks(同域去重)
              └─ finger.ts: techFingerprint / grabBanner(TCP) / checkSecurityHeaders / probeSensitivePaths / matchCve(NVD 2.0)
```

不变量（invariants）：
1. **I1 工具数恒为 8**：`src/index.ts` 内 `reg({...})` 计数 = 8；`plugin_list` 或注册桩脚本可判真假。
2. **I2 execute 不向外抛**：8 个 `execute` 全经 `safe()` 收口 → 恒返回 `{ok:false,error:string}`。
3. **I3 无持久化**：本插件**不写任何文件、不建缓存、不记配额**——每次调用都是无状态探测（重启前后行为一致，可用两次同参调用结果相同判真假）。
4. **I4 URL/域名/端口先校验后出网**：非法输入直接 `{ok:false,error:...}`，**不发请求**（判据：非法输入下响应时间 < 10ms）。
5. **I5 输出必过 schema**：8 个工具 `output.schema` 均 `additionalProperties:false`，字段集封闭。

## 4 · 契约

### 4.1 数据结构与落盘
- **无缓存、无凭据**：本插件不读 `config` 之外的任何外部状态（`Config` 只有 `enabled: boolean`，默认 `true`）。
- **唯一的落盘写入 = 扫描轨迹**（2026-09-14 S4 证据层，见 §4.4）：`<DSH_HOME>/redteam-trace.jsonl`，只记**目标（脱敏后）与计数**，不记响应正文；插件自身无其它持久化、无状态文件、无凭据。
- **出网端点（全部公开、无 key）**：`crt.sh/?q=%25.<domain>&output=json`、NVD `services.nvd.nist.gov/rest/json/cves/2.0`、目标站本身（`<base>/<path>`）；**无外部进程**（banner 走 `node:net` TCP，不调 nmap/nc）。
- **失败面**：读失败/超时 → `dirBrute`/`probeSensitivePaths` **静默跳过该条**（记入「未发现」）；`crt.sh` 失败 → 抛错（重试 3 次、退避 1.5s/3s/4.5s 后仍失败）；NVD 失败 → 抛 `NVD API HTTP <status>`。**注意**：「跳过」与「不存在」在输出上不可区分（见 §10 U2）。

### 4.2 裁决（纯函数优先）
| 输入状态 | 裁决 | 理由 | 语义依据 |
|---------|------|------|---------|
| `domain` 空或含非法字符（非 `^[a-z0-9.-]+$`） | `{ok:false,error:'domain 格式无效'}` | 不发请求，省目标侧噪音 | I4 |
| `url` 不以 `http(s)://` 开头 | `{ok:false,error:'url 必须是 http(s):// 开头'}` | 同上 | I4 |
| `port` 非 1–65535 | `{ok:false,error:'port 无效'}` | 同上 | I4 |
| 目录探测 `status ∈ {404, 0}` | 不记为存在 | 404 = 无；0 = 连接失败 | 存在判据 |
| 敏感路径 `status === 200` 且 `.git/HEAD` 响应体以 `ref:` 开头 | `note='Git 仓库泄露!'` | 用响应体特征压 SPA 全 200 误报 | §5 已知边界 |
| 敏感路径 `status === 200` 且 `.env` 响应体含 `KEY\|SECRET\|PASS\|TOKEN` | `note='环境变量疑似泄露!'` | 正文特征判真泄露 | 同上 |
| NVD 无匹配 | `{ok:true,results:[]}`（render 显示「未找到匹配 CVE」） | 空 ≠ 错 | I2 |

### 4.3 调用点清单 `[MUST]`

| 调用方 | 调用点（文件:符号） | 时机 |
|-------|------------------|------|
| cordis 组合 | `.dsh/profiles/web/cordis.patch.yml:176`（`id: agent-red-team` / `name: dsh-red-team`，无 config → 用默认 `enabled:true`） | web 启动装配 |
| cordis 装配 | `src/index.ts:apply(ctx, config)`（`export const inject = ['tools']`） | 插件挂载时 |
| 工具注册 | `src/index.ts:reg()` → `ctx.tools.register(defineTool(tool))` | `apply()` 内同步 8 次 |
| 启动日志 | `src/index.ts:257` → `logger.info('红队工具面就绪（8 工具，仅限授权测试）')` | `config.enabled === true` 时 |
| 我（模型/会话） | 8 个 `execute(args)`（`red_subdomain_enum` … `red_cve_match`），异常统一经 `src/index.ts:safe()` 收口 | 每次工具调用 |
| 子域枚举 | `src/index.ts:48` → `src/enum.ts:enumSubdomains(domain, limit)`（`crt.sh` 直 fetch + AbortSignal 20s + 3 次退避） | `red_subdomain_enum` |
| 目录枚举 | `src/index.ts:78` → `src/enum.ts:dirBrute(url, extra, timeout)`（并发 10、`redirect:'manual'`、UA `Mozilla/5.0 (Windows NT 10.0; Win64; x64)`） | `red_dir_brute` |
| 链接爬取 | `src/index.ts:107` → `src/enum.ts:crawlLinks(url, maxLinks)`（`href`/`src`/`action`，同源过滤按 **`URL.origin` 精确比较**——2026-09-14 修复：旧实现用 `href.startsWith(base.origin)` 前缀比较，会把异源当同源） | `red_crawl_links` |
| 指纹/探测 | `src/index.ts:136/163/194/220/250` → `finger.ts:techFingerprint / grabBanner / checkSecurityHeaders / probeSensitivePaths / matchCve` | 对应 5 个工具 |

### 4.4 观测轨迹契约（S4 证据层 · 2026-09-14）

**落盘路径（单一真源）**：`<DSH_HOME>/redteam-trace.jsonl`——`DSH_HOME` 由 `src/trace.ts:resolveHome()`（`DSH_HOME` 环境变量 → 回退 `<homedir>/.dsh`）解析，`redTracePath(home)` 是唯一文件名来源；本机解析为 `E:\alice\.dsh\redteam-trace.jsonl`。一行一阶段（单行 JSON，可 `tail`/`grep`），追加写，无轮转。开关 `DSH_REDTEAM_TRACE=0`（缺省开启）。

**阶段枚举**：`boot`（`apply` 时一行，自报 `enabled` + 8 个工具名）｜`scan/start`（调用前）｜`scan/end`（成功收尾）｜`scan/error`（内层函数抛错）。

**行 schema**（键序固定，可选字段按序前插）：

| 字段 | 语义 | 五问 |
|------|------|------|
| `atMs` / `pid` / `build` | 写入时刻 / 进程 pid / `<version>@<lib/trace.js mtime ms>` | Q1 |
| `tool` / `target` | 工具名（`red_crawl_links` …；boot 行为 `apply`）/ **脱敏后**目标 | Q2 |
| `phase` / `failure?` / `error?` | 阶段枚举 / 失败分类（`http-4xx`\|`http-5xx`\|`dns`\|`refused`\|`timeout`\|`network`\|`parse`\|`abort`\|`unknown`）/ 原文裁剪 200 字符 | Q3 |
| `raw?` / `hits?` / `stats?` | **过滤前原始条数** / **过滤后条数** / `{raw,kept,dropped,reasons}`——`reasons` 是**可 grep 的过滤依据** | Q4 |
| `textChars?` | 文本型结果长度（banner 字符数；与「命中条数」语义不同，单列不混用） | Q4 |
| `durationMs` | 每次工具调用实耗（`scan/start` = 0） | Q5 |
| `cfg?` | 仅 `boot`：`{enabled, tools[]}` | Q1 |

**过滤依据（`stats.reasons` 键枚举）**：链接——`scheme`（`javascript:`/`#`/`data:`）｜`off-origin`（异源，含旧前缀比较会误收的两类：异端口 / `.evil.com` 后缀域）｜`duplicate`｜`invalid-url`｜`over-limit`；子域——`not-subdomain`｜`too-long`（≥100）｜`duplicate`｜`over-limit`；目录枚举——`not-found-or-error`；安全头——`missing`（= missing 头数，`raw` = present+missing = 7）。

**隐私不变量（MUST）**：`target` 经 `redactTarget`（URL userinfo → `scheme://user:<redacted>@`、键名像凭据的 query 值 → `<redacted>`、主目录前缀 → `<home>`）；**响应正文/banner 正文从不落盘**（可能含他人数据与凭据），只落长度。

**观测不反噬主流程（MUST）**：全部落盘 IO 吞错并返回 `bool`；`safe()` 的返回语义（`{ok:true,value}`/`{ok:false,error}`）与异常分类**不受轨迹影响**（含「`DSH_HOME` 不可写」退化路径，见 A19）。

**调用点清单（MUST）**：

| 调用点（文件:符号） | 阶段 | 内容 |
|---|---|---|
| `src/index.ts:apply` → `redTraceBoot({enabled, tools: TOOL_NAMES})` | `boot` | 生效面自报（一次装载一行） |
| `src/index.ts:safe`（**唯一落笔收口**，被 8 个工具的 `execute` 各调一次） | `scan/start` / `scan/end` / `scan/error` | 三阶段 + `hitsOf()` 抽出的计数/统计 |
| `src/trace.ts:hitsOf` ← `safe` | — | 从内层返回值抽 `raw/hits/stats/textChars`（**形状不认识就返回空，不猜**） |
| `src/enum.ts:crawlLinks` → `pure.extractLinksDetailed` | — | 带出链接过滤依据（`stats`） |
| `src/enum.ts:enumSubdomains` → `pure.parseCrtShNamesDetailed` | — | 带出子域清洗依据（`stats`） |
| `src/enum.ts:dirBrute` | — | 带出 `raw = 探测路径数` / `kept = 非 404 命中数` |
| `src/pure.ts:extractLinks` / `parseCrtShNames` | — | 原 API 保留，是 `*Detailed` 的薄委托（**零漂移**：机械核对 57 组输入 0 差异） |

## 5 · 边界与信任

- **能力边界 ≠ 沙箱（本插件最关键的诚实声明）**：代码里**没有**目标白名单、没有授权校验、没有速率限制、没有内网/外网区分——它能打到任何可达主机。**授权是调用者（我）的硬约束，不是插件的能力**。
- **不越界清单**：不含 exploit/载荷/上传/写入型请求（全是 GET/HEAD 探测）；不破解认证；不做端口扫描（只有单端口 banner）；不抓取第三方数据回传。
- **合规红线（README 明示，本文承接）**：仅用于主人**自有/明确授权**的系统与开源靶场；不触碰未授权第三方系统。
- **已知边界（必须写进结论，不许掩盖）**：SPA（Vite/React 等）对任意路径返回 200 → `red_dir_brute`/`red_sensitive_paths` 会**全 200 误报**；`.git` 泄露用响应体 `ref:` 特征压误报，其余路径无此保护。
- **失败面**：网络失败「静默跳过」会把「探测不到」渲染成「不存在」——语义上必须由调用者区分（见 §10 U2）。

## 6 · 与既有机制的关系

- **组合变更纪律（AGENTS.md §5.11）**：改本插件源码 = 改组合 → 重启前必须 `preflight_check`（判据：`lib` 产物 mtime vs web 进程启动时间）。
- **热重载/守护**：`plugin-*` 工具 → 哨兵 `.hot-reload-flag` → 守护预检 → kill+重启 → 唤醒；重启原语 `daemon_restart`。
- **语义文档系统（§5.20）**：本文是该能力的主副本；§7 的 `pending` 计入注册表 `acceptance.pending`（`semantic_check` D1–D6）。
- **生态位**：与 `dsh-search-pro` 的 `enum_subdomains` 语义重叠但实现不同（**非同一副本**，见 §10 U3）；与 `dsh-blue-team`（防御）/`dsh-cyber-range`（靶场）/`dsh-exploit-kit`（利用）构成红线内的分工；技能 `cyber-range` 提供「怎么用」，本文提供「它是什么」。

## 7 · 可证伪验收清单

| # | 可证伪命题 | 证据（单测名/命令/日志行/HTTP） | 状态 |
|---|-----------|------------------------------|------|
| A1 | 工具面恰为 8 个 | `Select-String src/index.ts -Pattern "^\s*name: 'red_"` 计数 = 8 | 已实测（2026-09-14） |
| A2 | `apply()` 不抛且注册 8 工具 | `node -e "import('E:/alice/self-plugins/dsh-red-team/lib/index.js').then(m=>{const t=[];m.apply({tools:{register:x=>t.push(x.name)},logger:()=>({info(){}})},{enabled:true});console.log(t.length)})"` → `8` | 待验收 |
| A3 | 启动日志出现一次 | web 日志行 `红队工具面就绪（8 工具，仅限授权测试）` | 待验收 |
| A4 | 非法域名被拒且不出网 | `red_subdomain_enum domain="a b"` → `{ok:false,error:'domain 格式无效'}` | 待验收（源码判据 §4.2） |
| A5 | 非 http(s) URL 被拒 | `red_dir_brute url="ftp://x/"` → `{ok:false,error:'url 必须是 http(s):// 开头'}` | 待验收 |
| A6 | 非法端口被拒 | `red_banner_grab host="127.0.0.1" port="70000"` → `{ok:false,error:'port 无效'}` | 待验收 |
| A7 | .git 泄露按响应体特征判定 | 靶场 `<base>/.git/HEAD` 返回 200 且体以 `ref:` 开头 → note = `Git 仓库泄露!` | 待验收 |
| A8 | CVE 按 CVSS 降序 + exploit 标注 | `red_cve_match software="openssl" version="1.0.2"` → 结果 CVSS 单调不增，含 `⚠有exploit参考` 行 | 待验收 |
| A9 | 无持久化副作用 | 连续两次同参调用返回等价结果；插件目录无新增文件 | 待验收 |
| A10 | 线上跑的是当前构建 | `(Get-Item lib/index.js).LastWriteTime = 2026-08-23T12:40:56` 晚于 `src/index.ts`（12:39:21），早于 web 进程启动（2026-09-14 10:05:47） | 已实测（2026-09-14） |
| A11 | 回归能力存在且绿 | `npm test`（= `node --test "tests/*.test.mjs"`，跑 `lib/` 产物，**零网络/零目标交互**）→ **20 pass / 0 fail** | ✅ 2026-09-14 |
| A12 | 三张内置表结构不变量 | `tests/pure.test.mjs`：框架特征 19 条且正则**全部大小写不敏感**；安全头 7 项 present+missing 恒等于 7；字典含 `.git/HEAD`/`.env` | ✅ 2026-09-14 |
| A13 | 脏数据保守返回 | 非数组/缺 `name_value`/空白行/超长名（≥100）→ 安全跳过；NVD 空响应/缺 metrics → `cvss:null, severity:'UNKNOWN'` 不抛错 | ✅ 2026-09-14 |
| A14 | **同源过滤名副其实**（真缺陷修复） | 修复前 `extractLinks` 用 `href.startsWith(origin)` ⇒ `https://a.com:8443/x` 与 `https://a.com.evil.com/x` 被误判同源；修复后按 `URL.origin` 精确比较 | ✅ 2026-09-14 |
| A15 | crt.sh 名单清洗语义（apex 不算子域） | `*.Example.com` 去 `*.` 后是 apex ⇒ 被丢弃；`endsWith('.example.com')` 带点判定 | ✅ 2026-09-14 |
| A16 | **过滤依据可查**（§4.4 核心） | `extractLinksDetailed(DEFECT_HTML,'http://a.com/',50).stats` → `{raw:9,kept:2,dropped:7,reasons:{scheme:3,'off-origin':2,duplicate:1,'invalid-url':1}}`（异端口 + `.evil.com` 两类旧误收样本都在 `off-origin` 里现形） | ✅ 2026-09-14 |
| A17 | 扫描轨迹落盘且五问可答 | 一次 `red_crawl_links` 后 `tail -3 "$DSH_HOME/redteam-trace.jsonl"` → `boot` + `scan/start` + `scan/end`（含 `tool`/`target`/`raw`/`hits`/`stats`/`durationMs`） | ✅ 单测级已实测（接线用例）；**线上待验收**（部署后 tail 真实文件） |
| A18 | 失败分类可 grep（Q3） | 网络失败 → `scan/error` 行 `failure: 'dns'`（`ENOTFOUND` 样本；分类表见 §4.4） | ✅ 2026-09-14 |
| A19 | **观测不反噬**（含接线级尸体测试） | `DSH_HOME` 父路径是普通文件 → `redTrace` 返回 `false` 且不抛；`apply` + 工具调用照常返回 `{ok:true,links:[…]}` | ✅ 2026-09-14 |
| A20 | **隐私红线** | 目标 `https://admin:hunter2@a.com/x?token=s3cr3t&access_key=AKIA…&page=2` → 落盘行搜不到任一凭据串且含 `<redacted>`；`page=2` 保留可诊断 | ✅ 2026-09-14 |
| A21 | **搬家零漂移（机械核对）** | HEAD 版 `pure.ts`（node 类型剥离直跑）与 `lib/pure.js` 在 **57 组输入**（5 组 HTML × 4 limit + 9 组脏名单 × 3 limit + 6 个未动函数对照）上序列化输出**逐字相同** → `对比次数=57 不等价=0` | ✅ 2026-09-14 |

**生效判据**：① `pnpm build`（`tsc -p tsconfig.json`）后 `lib/*.js` mtime 必须晚于对应 `src/*.ts`；② web 进程启动时间必须晚于 `lib/index.js` mtime（旧实例跑旧代码 = 未生效）；③ 行为判据：`red_*` 出现在工具面且启动日志打印「8 工具」；④ **证据层判据（2026-09-14 新增）**：任一 `red_*` 调用后 `tail -3 "$DSH_HOME/redteam-trace.jsonl"` 出现该次调用的 `scan/start`+`scan/end`（或 `scan/error`），且 `build` 的 mtime 段 == `stat -c %Y lib/trace.js`×1000。
**回退**：① 源码级——`git -C self-plugins/dsh-red-team revert <commit>`（当前 HEAD `d5efd7f`）后重新 build + `preflight_check` + `daemon_restart`；② 配置级——`plugin_stop dsh-red-team` 或从 `cordis.patch.yml` 移除 `agent-red-team` 行 → 哨兵重启（本插件无状态，停用即完全退出，无残留；轨迹文件保留，删之即净）；③ 应急——把 `Config.enabled` 置 `false`（工具仍注册，仅日志分支变化，**不作为真正的停用手段**）；④ 只关证据层——`DSH_REDTEAM_TRACE=0`（进程级环境变量，不触业务代码）。

## 8 · 与实现的关系

- **主实现与模块职责**：`src/index.ts`（装配 + 8 工具 + 内联 `render` + **`safe()` 观测收口**）；`src/pure.ts`（**纯层，零 IO**：`FRAMEWORK_MARKS`/`matchFrameworks`、`SEC_HEADERS`/`splitSecurityHeaders`、`SENSITIVE_PATHS`/`classifySensitivePath`、`DIR_DICT`/`buildDirPaths`/`isInterestingStatus`、`extractTitle`/`extractLinks`/`extractLinksDetailed`、`parseCrtShNames`/`parseCrtShNamesDetailed`、`mapCves`——2026-09-14 从 enum/finger 抽出，仅搬家；`*Detailed` 变体是同日新增的**统计出口**，原函数为薄委托）；`src/enum.ts` = 子域枚举（crt.sh）/目录枚举（63 条字典、并发 10）/链接爬取（同源去重）；`src/finger.ts` = 技术栈指纹（19 特征）/banner（TCP + `HEAD / HTTP/1.0` 探测串）/安全头（7 项）/敏感路径（17 条）/CVE（NVD 2.0）；`src/trace.ts` = **观测层纯函数 + 薄 IO**（2026-09-14 新增：`resolveHome`/`redTracePath`/`selfBuild`/`redactTarget`/`redactHome`/`classifyFailure`/`clip`/`asTraceStats`/`hitsOf`/`serializeTraceEntry`/`parseTraceEntries`/`readTraceEntries`/`appendTraceEntry`/`redTrace`/`redTraceBoot`/`traceEnabled`）。
- **测试**：`tests/pure.test.mjs`（20 用例）、`tests/trace.test.mjs`（**23 用例**：脱敏/分类/命中抽取/过滤依据/序列化/落盘/尸体测试/隐私尸体测试/**接线测试**——真 `apply` + 假 ctx + fetch 桩，零真实目标）；`npm test` → **43 pass / 0 fail**（2026-09-14）。
- **同语义副本**：无（无跨仓平行语义）。
- **未实现/未验证**：~~**本仓库无 `scripts/` 与 `tests/`**——§7 除 A1/A10 外均为源码推证，**无自动化回归**~~ **已补（2026-09-14）**：判定层已可离线回归（A11–A15）；**观测层已可离线回归（A16–A21）**；A2–A9 属**真实目标交互**，仍需在授权靶场验收；`red_dir_brute` 的 `size` 取自 `content-length` 响应头，无该头（分块传输）时恒显示 `0 B`（语义上「大小未知」被渲染成「0」）。

## 9 · 实践修订记录

- **2026-09-14 补课：本插件此前无语义文档（可维护性工程）**
  - 语义**被确认**：8 工具、`inject=['tools']`、`Config` 仅 `{enabled}`、无落盘/无凭据/无外部进程。
  - 语义**被补充**：三张内置表的**真实条数**（字典 63 / 敏感路径 17 / 框架特征 19 / 安全头 7）、输入校验的精确判据、「同源过滤」与「存在判据」的具体形态。
  - 语义**被修正**：README 写「内置 **70+** 字典」「**20** 框架特征」——与源码不符（分别 **63** 与 **19**），本文以源码为准（见 §10 U1）。
  - 教训（回写技能 `semantic-doc-first`）：README 的**数量型声明**是最易漂移的语义，任何「N 个/N 条」都必须能被一次计数命令证伪——写不出计数命令的数量声明不该写。

- **2026-09-14 可维护性补课（批次 W3）：判定层抽纯 + 20 测试 + 修同源过滤缺陷**
  - 语义**被确认**：`classifySensitivePath` 的**顺序覆盖**语义（多条命中时最后一条胜出）；`dirBrute` 的存在判据是「非 404 且非 0」；`mapCves` 的 CVSS v3.1 优先/回落 v2、缺失记 0 参与排序。
  - 语义**被补充**：新增 `src/pure.ts`（7 组判定函数 + 3 张内置表导出），`enum.ts`/`finger.ts` 只留 fetch/TCP IO；表从此**可被外部计数证伪**（A12）。
  - 语义**被修正（真缺陷，先证伪后修）**：`extractLinks` 的「同源过滤」用 `href.startsWith(base.origin)` 做**字符串前缀**比较 ⇒ `https://a.com:8443/x` 与 `https://a.com.evil.com/x` 都被当成同源收录——「同源」名不副实（对红队结论是**噪音/误导**，不是 SSRF，因为爬虫只请求入口 URL）。修法：改用 `URL.origin` 精确比较。
  - 语义**被修正（预期写错，不是代码错）**：`parseCrtShNames` 的 `*.Example.com` 去 `*.` 后得到 **apex**，而判定是 `endsWith('.example.com')`（带点）⇒ apex 不入列。按真实语义（子域枚举不该含 apex）改写测试预期并加注释。
  - 教训：**「A 与 B 同源」这类断言必须点名比较方式**——写「同源过滤」四个字时，实现在做前缀匹配，两处语义差了一个 `:8443` 和一个 `.evil.com`；判定函数的注释必须写清比较算子，而不是写结论词。

### 2026-09-14 可维护性补课（批次 S4-C）：扫描轨迹证据层 + 23 测试

- 语义**被补充**：新增 §4.4「观测轨迹契约」——落盘路径 `<DSH_HOME>/redteam-trace.jsonl`、阶段枚举 `boot`/`scan/start`/`scan/end`/`scan/error`、行 schema、**过滤依据键枚举**、隐私不变量、观测不反噬保证、**调用点清单**（`apply` 的 boot + `safe()` 唯一收口 + 三个统计出口 + 两个薄委托）。
- 语义**被修正（原缺陷面从「已修复」升级为「可观测」）**：`extractLinks` 的同源前缀缺陷修好后，外部只能看到「少了几条链接」，看不到**为什么少**。现在 `stats.reasons` 把 `off-origin` 单列——旧缺陷的两类样本（异端口 `https://a.com:8443/x`、后缀域 `https://a.com.evil.com/x`）若再次被误收，`off-origin` 计数会立刻掉下来（A16 即为该回归夹具）。
- 语义**被修正（文档漂移，D7）**：§4.3 仍写「同源过滤 `u.startsWith(base.origin)`」——这是**修复前的实现**，已改为「按 `URL.origin` 精确比较」。文档比实现旧一天，正是 D3 类漂移。
- 语义**被修正（§4.1 的「无落盘」不再成立）**：本插件现在有且只有一个落盘写入（轨迹），已改写该条并按「只记目标与计数、不记正文」划清隐私边界。
- 语义**被补充（零漂移的机械证据）**：`extractLinks`/`parseCrtShNames` 改名逻辑搬进 `*Detailed` 后，原名函数成为薄委托；用 **HEAD 版 `pure.ts`（node 类型剥离直跑）与 `lib/pure.js` 在同一批输入上比对序列化输出**——57 组输入 0 差异（A21）。这比「人眼 diff」强：比较的是**运行结果**，不是文本。
- 教训：**过滤函数的返回值里没有「丢弃」这一半事实**——一个只返回 `kept` 的过滤函数，在本插件里等于把「误收/误丢」都藏进了结果数量。观测层要落的是**两侧**（`raw` 与 `kept`）与**依据**（`reasons`）。

## 10 · 未决问题

- **U1 README 计数漂移**：README「70+ 字典 / 20 框架特征」vs 源码 63 / 19。倾向：改 README 为 63/19（**需主人裁定**：README 属交付物，本任务禁改源码/README）。
- **U2 「跳过」与「不存在」不可区分**：`dirBrute`/`probeSensitivePaths` 对超时/网络错误静默跳过，输出与「探测过且不存在」同形——对红队结论是**假阴性风险**。倾向：结果里加 `errors: n` 计数字段（需改代码）。
- **U3 与 `dsh-search-pro/src/deep.ts:enumSubdomains` 的双实现**：search-pro 有 certspotter 兜底、red-team 无 → 同一目标两边可能给出不同子域集合。倾向：red-team 只保留「攻击面视角」，子域枚举统一指向 search-pro（需裁定，涉跨插件契约）。
- **U4 无自动化回归**：本仓库无 `scripts/`/`tests/`。倾向：按技能 `dsh-plugin-testability` 把「输入校验 + 存在判据 + 敏感路径 note 判定 + CVE 排序」抽成纯函数并配 `node --test` 单测。
  → **已闭环（2026-09-14）**：`src/pure.ts` + `tests/pure.test.mjs`（20 用例）；A11–A15 全绿。「输入校验」部分在 `index.ts` 的内联 `render`/参数校验里，仍需后续抽离（见 U6）。
- **U6 `index.ts` 的参数校验仍不可测**（本次新增登记）：8 个工具的入参校验（host/url/word 格式、必填项）写在 `execute` 里，属可抽纯函数的部分。倾向：抽 `src/validate.ts` 并在 offline 测试里断言「非法 host / 空 wordlist / 非 http URL」被拒；优先级低于真实目标验收。
- **U5 授权校验缺位**：本插件无目标白名单（能力 ≠ 沙箱）。倾向：**不加**技术门禁（会被绕过，属伪安全），改为文档+调用者硬约束（本文 §5）；若主人要求，可加「目标必须在 `config.allowHosts` 内」的**显式**白名单开关（默认关闭）。
- **U7 轨迹文件无轮转**（2026-09-14 S4-C 新增）：`<DSH_HOME>/redteam-trace.jsonl` 追加写、无上限。粗算每次调用 2 行 × ~350B，8 工具高频扫段会累积。倾向：先观察（与 `preflight-trace.jsonl` 等现状一致），超 ~10MB 再引入有界裁剪。
- **U8 `dirBrute` 的失败态仍与「不存在」合并**（U2 的观测侧进展）：`stats.reasons['not-found-or-error']` 记的是**合并计数**，仍分不出 404 与网络错误。倾向：把 `worker` 的 `catch` 分支计数单列（`network-error`），这需要动 IO 层代码（本次只加观测、不改行为，故未做）。
- **U9 线上轨迹验收未做**（2026-09-14 S4-C）：A17 的「线上」一半要等部署 + 重启后 `tail` 真实文件才能标 ✅。本批次不部署（派发纪律），显式挂起。
