# noir-prober

读取 noir 生成的 JSON 报告，为其中每个端点拼装 HTTP 请求并实际请求一次，按响应码和页面质量筛选，把"合法端点"按原格式写回输出目录。同一 URL 的多个方法会合并，`response` 按方法只记录状态码和是否需要登录；Cookie 值只在文件顶层写一次。不保存 HTML 正文。

筛选规则移植自 Witcher 的 `base/helpers/request_crawler/param_minimizer.js`（`quickPrecheck` / `visit`），并针对本次目标（PhoenixCart / PHP 8.4）做了显式适配，见下文。默认是严格模式：不接受只有 PHP 诊断页的端点。

## 用法

```bash
# 严格模式（默认）
python3 noir_prober.py test/phoenix.json -o output

# 带 cookie 访问需要登录的端点
python3 noir_prober.py test/phoenix.json -o output \
  --cookie 'cepcAdminID=...; ceid=...; PHPSESSID=...'

# 从文件读取 cookie（支持 "a=1; b=2" 或 Netscape cookie jar）
python3 noir_prober.py test/phoenix.json -o output --cookie-file cookies.txt
```

常用参数：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-o, --output-dir` | `output` | 输出目录 |
| `--workers` | `8` | 并发请求数 |
| `--timeout` | `15` | 读超时（秒） |
| `--max-time` | `60` | 单个请求的总耗时预算（秒），超过后保留已收到的部分正文 |
| `--connect-timeout` | `5` | 连接超时（秒） |
| `--param-value` | 空串 | 空参数（noir 用 `''` 表示）的替代值 |
| `--cookie` | 无 | 每次请求都携带的 Cookie 字符串 |
| `--cookie-file` | 无 | 从文件读取 Cookie（原始串或 Netscape jar） |
| `--auth-probe` / `--no-auth-probe` | 开 | 对保留端点再发一次"不带 Cookie"的对照请求，判断是否必须登录 |
| `--keep-error-pages` | 关 | 放宽：把"只有 PHP/Xdebug 诊断页"的 200 端点也保留为 `error-page` |
| `--static-skip` | 关 | 不发请求，直接跳过明显的静态资源/退出/下载/纯分页 URL |
| `--limit N` | 0 | 只探测前 N 个端点（调试用） |
| `--dry-run` | 关 | 只打印拼装出的请求，不发送 |

输出（只有一个文件，不再生成 `report.json`）：

- `output/<输入文件名>`：保留输入的顶层结构和顺序（`endpoints` / `passive_results` / `errors` 等），`endpoints` 只保留筛选成功的条目。
- 同一 URL 的多个方法（如 GET+POST）合并为一个条目：原来的 `method` 变成 `methods` 数组，`params` 按 `get` / `post`（以及 `header` / `cookie`）分组。
- `response` 里每个方法只保留 `status`；需要登录的端点再额外加一次 `login_required: true`（不按方法重复）。
- 使用了 `--cookie` / `--cookie-file` 时，在顶层追加一次 `"cookies"`（名值对），不会在每个端点重复。
- 不再输出 `result`、`note`、`elapsed_ms`、`content_type`、`body_bytes`、`cookie_ok`、`location` 等字段；拒绝原因只出现在控制台摘要里。

合并后的条目示例：

```json
{
  "url": "http://172.28.8.69:8008/PhoenixCart/contact_us.php",
  "methods": ["GET", "POST"],
  "params": {
    "post": [
      {"name": "name", "value": ""},
      {"name": "email", "value": ""},
      {"name": "enquiry", "value": ""}
    ]
  },
  "response": {
    "GET": {"status": 200},
    "POST": {"status": 200}
  }
}
```

需要登录的 WordPress 后台示例（`login_required` 每个端点只写一次）：

```json
"methods": ["GET", "POST"],
"response": {
  "GET": {"status": 200},
  "POST": {"status": 200}
},
"login_required": true
```

参数分组规则：`header` / `cookie` 原样保留；POST/PUT/PATCH 上的 `form` / `json` / `file` 进 `post`；其余（`query`、GET 上的表单参数等）进 `get`。参数按 `(分组, 名字, 值)` 去重，所以 GET/POST 同名参数会分别出现在两个分组里（这是有意保留的区分）。

控制台摘要仍会统计筛选层级（`candidate` / `5xx-valuable` / `timeout-live` / 可选 `error-page`）和拒绝原因，但这些字符串不写进输出文件。

## 请求拼装

对 `endpoints[i]`：

- `url` / `method` 直接使用。
- `params` 按 `param_type` 分配：
  - `query` → URL 查询串（保留 URL 原有查询串，追加在其后）；
  - `form` → POST/PUT/PATCH 的请求体；对 GET/HEAD/DELETE/OPTIONS 则并入查询串（PHP 两种方式都能读到）；
  - `header` → 请求头；值为空时 `X-Requested-With: XMLHttpRequest`、`Host` 用目标主机、其它给 `1`；
  - `cookie` → Cookie。
- noir 把 PHP 源码里的空字符串写成字面量 `''`（两个单引号），拼装前会去掉成对引号，空值用 `--param-value` 填充。
- `--cookie` / `--cookie-file` 里的 Cookie 会附加到每个请求上。
- 请求不跟随重定向（`allow_redirects=False`），以便把 3xx 单独分类。
- 正文最多读 4 MB；判定使用完整正文（不是只取前 8 KB），5xx 诊断信号只看前 8 KB。
- 读正文使用 `--timeout`，整次请求另有 `--max-time` 总预算；两者触发时都保留已经收到的响应头和部分正文，不会据此判死端点。

## 筛选流水线

按顺序判定，命中即返回：

1. 网络错误（status 0）→ 拒绝。
2. `3xx` → Location 命中 `login/logon/signin/sign-in/sign_in/auth` 记为 `login-required`，否则 `redirect`；均拒绝。
3. `4xx` → 拒绝。
4. `5xx` → 前 8 KB ≥700 字节、有清晰 HTML 结构，且含业务/错误关键字（sql、warning、stack trace、exception、on line 等）或完整 HTML 且有 ≥160 字文本 → 保留为 `5xx-valuable`；否则拒绝。
5. Content-Type 为 `application/json`、`javascript`、`text/css`、`image/*`、`font/*` → 拒绝；必须是 `text/html`、`text/plain` 或空 → 否则拒绝。
6. 正文去空白后为空 → `empty-body`；`<320` 字节 → `short-body`。
7. HTML 结构检查：
   - 有 `<frameset` → 通过；
   - 完整 HTML（`<html></html><head></head><body></body>` 齐全）→ 需要至少 1 个结构标签（main/form/table/section/article/nav/header/footer/div）或 ≥120 字文本；
   - 半完整 HTML（`<html> <body> </body>` + ≥2 个结构标签）→ 需要 ≥120 字文本且文本占比 ≥0.18；
   - 不通过但正文 ≥320 字节且是"有价值的 PHP 错误页"（≥2 个错误标记，或 `<table` + xdebug/call stack）→ 默认拒绝；加 `--keep-error-pages` 才保留为 `error-page`。
8. 文本占比 <0.18 且没有有价值的错误页 → 若满足"完整 HTML + ≥3 个结构标签 + ≥800 字文本"（WordPress 后台、页面构建器这类内联 CSS/JS 很多的页面）则仍为 `candidate`；否则 `low-text-density`。
9. 以上 6–8 中任何一步本应拒绝时，如果本次响应是"已收到 2xx + HTML 响应头，但正文因超时/`--max-time` 不完整"，则改判为 `timeout-live` 并保留——只拿到部分正文不足以否定一个已经返回 200 的路由。
10. 其余情况 → `candidate`。

超时判定只看"是否已经拿到响应头"：连接失败/连响应头都没收到才算 `probe-failed`；已经收到 2xx 响应头之后无论正文停在哪一步，都属于 `timeout-live`/`candidate`。

结构标签：`<main`、`<form`、`<table`、`<section`、`<article`、`<nav`、`<header`、`<footer`、`<div`。
错误标记：`xdebug-error`、`call stack`、`warning:`、`notice:`、`fatal error`、`parse error`、`uncaught`、`stack trace`、`traceback`、`simplexml_load_string`、`trying to get property`、`on line <i>`、`xe-warning`、`xe-notice`、`xe-fatal-error`。

## 登录端点的识别（--cookie + --auth-probe）

1. 带 Cookie 请求目标端点；若仍 302 到登录页，记为 `login-required`，只计入控制台摘要的拒绝统计，不写进输出。
2. 若带 Cookie 请求成功（`candidate` / `5xx-valuable` / `timeout-live`），再用一个全新的、不带任何 Cookie 的会话请求同一 URL 作为对照：
   - 对照请求返回 401/403，或 3xx 且 Location 命中登录路径 → 该页面必须登录，在该端点条目上加 `"login_required": true`（GET/POST 合并后只写一次）；
   - 对照请求同样正常 → 公开页面，不加该字段。
3. 对照请求只对保留端点发起（`--no-auth-probe` 可关闭），不会让请求量翻倍。
4. 整次运行用到的 Cookie 名值对只在输出顶层 `cookies` 字段出现一次；端点内部不再重复，也不记录哪些 Cookie 实际参与了某个请求。

## 与参考实现的差异

1. **完整正文判定**：参考实现的前端快检只取响应片段，本工具用完整正文判断 HTML 结构，避免"页面开头一大段 Xdebug 表格、真正的 `<html>` 在 8 KB 之后"被误杀。
2. **可选的 `error-page` 层**：目标环境是 PHP 8.4 跑老版本 PhoenixCart，几乎每个页面开头都会输出 `Deprecated: Constant SID is deprecated ... start_session.php on line 67` 的 Xdebug 页。部分页面（如 `account.php`）正文全是这张诊断表，严格模式下会被丢弃。默认保持严格；需要时用 `--keep-error-pages` 把它们作为 `error-page` 单独保留，与真正渲染出的 `candidate` 区分。
3. **登录识别**：参考实现把 3xx 一律记作重定向，本工具把"重定向到登录页"单独记为 `login-required`，并在输出中按方法标记 `login_required`。
4. **超时容忍**：参考实现遇到读超时直接放弃；本工具在已拿到响应头后保留部分正文，2xx + HTML 的情形记作 `timeout-live`，不因页面大/慢而误杀端点。
5. **富文档豁免**：WordPress 后台等页面内联 CSS/JS 极多、文本占比低于 0.18，但结构完整且文本量足够；满足条件时仍判为 `candidate`，避免整片后台被 `low-text-density` 误杀。

## 测试结果

### test/phoenix.json（默认严格模式）

```
total 123
kept     22 requests / 20 endpoints (candidate 22)
rejected 101 (login-required 47, no-clear-html-structure 44, empty-body 9, low-text-density 1)
```

使用本次提供的 Cookie（`cepcAdminID` / `ceid` / `AjaXplorer` / `PHPSESSID`）后，结果仍是 22 个请求、20 个端点；47 个 admin 端点继续 302 到 `admin/login.php`，计入 `login-required`——说明该 Cookie 对应的服务端 session 已失效（容器内找不到 `sess_b1f281939f05a54c1f602ffefa1b7507` 会话文件）。输出的顶层 `cookies` 字段仍会原样记录这组 Cookie。

其余说明：

- 44 个 `no-clear-html-structure` 是 `account.php` 一类"正文只有 Xdebug 诊断表"的端点；加 `--keep-error-pages` 后总保留数变为 66（candidate 22 + error-page 44）。
- 9 个 `empty-body` 是 `install/includes/` 下的 include/翻译文件与 `install/rpc.php`，直接访问返回 0 字节，不是页面。
- 1 个 `low-text-density`：`admin/login.php`；`install/install.php` 因满足富文档条件已判为 `candidate`。

### test/wp.json（`--cookie-file test/wp_cookies.txt`）

```
total 5221
kept     55 requests / 37 endpoints (candidate 54, 5xx-valuable 1)
rejected 5166
  no-clear-html-structure 1649   4xx 554        empty-body 2763
  short-body 54                  redirect 28    login-required 4
  non-html 33                    non-interactive-ct 6
  low-text-density 6             5xx-no-signal 46   probe-failed 23
timed_out 0, truncated 0, kept_login_required 54
```

54 个 `candidate` 全部是带 Cookie 才能访问的 WordPress 后台页面（`wp-admin/index.php`、`options-general.php`、`plugins.php`、`site-editor.php`、`users.php`、`upload.php` 等 GET/POST 屏幕），共合并成 37 个端点（18 个 URL 同时有 GET+POST），其中 36 个条目带 `login_required: true`。唯一的多筛项是 `wp-config-sample.php`：它返回 500 的数据库错误页，命中 `5xx-valuable` 的"完整 HTML + 错误关键字"规则，但它只是一个示例配置文件，不是端点。`index.php` 因 301 到 `/wordpress/` 被拒绝；`/wp-json/wp/v2/posts` 在纯静态固定链接下 404（REST 实际入口是 `?rest_route=/wp/v2/posts`，返回 JSON，按规则拒绝）。
