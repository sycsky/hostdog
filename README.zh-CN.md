# hostdog

[English](README.md)

Linux 服务器入侵看门狗：用规则检测入侵，把告警发到聊天工具，并可让 AI Agent（Claude Code 或 Pi）解读每条告警。

```bash
npx hostdog scan      # 检查一次本机；不需要 root，也不做任何改动
```

## 能检测什么

| 方面 | 例子 |
|---|---|
| 登录 | SSH 暴力破解、多次失败后登录成功、root 密码登录、陌生地址登录、伪造日志 |
| 进程 | 反弹 Shell、挖矿、从 `/tmp` 或 `/dev/shm` 运行的程序、无文件程序、Web 服务启动 Shell、删除日志 |
| 文件 | `authorized_keys`、sudoers、`sshd_config`、PAM、cron、systemd 单元、`ld.so.preload`、用户账号的改动 |
| 网络 | 新增监听端口、外连挖矿或远控常用端口 |

告警可发到飞书、钉钉、企业微信、Telegram、Slack 或任意 JSON Webhook。

## 安装

需要带 systemd 的 Linux 服务器和 Node.js 22.13 以上版本。目前支持 Ubuntu 和 Debian。

```bash
npm install -g hostdog
hostdog setup         # 选择 Agent 和告警渠道；安装服务时会请求 sudo
hostdog test          # 发送一条测试告警
hostdog doctor        # 检查配置和权限
```

`setup --dry-run` 只显示将要安装的内容。如需免交互安装，先写好配置文件，再运行 `hostdog setup --config hostdog.json --yes`。

| 命令 | |
|---|---|
| `hostdog status` | 检测是否在运行、覆盖了哪些方面 |
| `hostdog alerts -n 50` | 最近的告警，包括未发送的 |
| `hostdog ui` | 在浏览器中查看告警、修改设置 |
| `hostdog ui enable` | 让这个网页一直开着，用密码登录 |
| `hostdog inspect` | 让 Agent 立即巡检整台机器 |
| `hostdog login` | 用自己的 Claude 订阅账号登录 Claude Code（`--console`：按 API 用量计费） |
| `hostdog upgrade` | 更新到最新版本，包括已安装的服务 |
| `hostdog uninstall [--purge]` | 卸载 |

## 使用前须知

- **拿到 root 的攻击者可以关掉它。** 对方能停止 hostdog 或删除记录。目前还不会把日志同步到其他机器，失联时也不会报警。如果某天没收到每日摘要，请查明原因。
- **可能漏掉一闪而过的进程。** 进程每 2 秒轮询一次。
- **以安装时的状态为基准。** 首次运行会把现有文件和端口当作正常状态。已存在的明显恶意内容会告警，但它无法判断某个已有的 SSH 密钥是不是你的。
- **只告警，不处置。** 不会封禁地址，也不会结束进程。

它是防火墙、系统更新和备份的补充，不能代替它们。

## 更新

hostdog 每天向 npm 查询一次有没有新版本，有的话会在每日摘要和 `hostdog ui` 里提示。它不会自己更新：需要你在网页上点“更新”，或运行 `hostdog upgrade`。

替换之前，它会先确认 npm 记录的来源是本公开仓库的发布流程，再核对校验值，并试运行新版本。用被盗的 npm 账号上传的版本会被拒绝。如果服务用新版本启动不了，会自动换回原来的版本。更新期间网页不用重新登录，检测会中断几秒。

| 安装方式 | 能否在网页上更新 |
|---|---|
| 系统服务（`hostdog setup`） | 能 |
| `npm install -g`，且你对安装目录有写权限 | 能，正在运行的 `hostdog run` 会自动重启 |
| 用 sudo 执行的 `npm install -g`、npx、pnpm、源码 | 不能，页面会给出要运行的命令 |

网页更新的是 `/opt/hostdog` 里的服务，不包括 npm 安装的 `hostdog` 命令。旧命令仍然能用，但不能把服务换回旧版本。更新需要能访问 `registry.npmjs.org`。设置 `"updateCheck": false` 可关闭每天的查询。

0.1 版还没有这个功能，需要先手动运行一次：`npm install -g hostdog@latest && hostdog upgrade`。

## AI 研判（可选，默认关闭）

| 级别 | 处理方式 |
|---|---|
| 高、严重 | 立即告警，Agent 的分析随后作为第二条消息发出。 |
| 中 | 先由 Agent 判断。至少有 80% 把握认为无害时归档，并列入每日摘要。Agent 出错时照常告警。 |
| 低 | 只记录，并计入每日摘要。 |

Agent 可以提高级别，但不能降低。

**哪些数据会离开服务器：** 每次研判会把规则、触发事件和最多 20 条相关事件（命令行、用户名、IP 地址、系统文件的变更行）发给模型服务商。常见格式的密钥会先打码，但无法保证全部识别。如果数据不能外传，请用 Pi 接本地模型。

### 每日巡检

规则每次只看一个事件。Agent 还会每天回头检查一遍整台机器，把发生过的事串起来：登录和 sudo 命令、账号、SSH 密钥、定时任务和服务、进程、网络连接、文件和软件包的变化，以及已有告警。发现可疑就告警，并附上原始证据。

启用 Agent 后自动开启，默认在服务器时间 04:00 运行。错过了会补上；连续失败三次会通知你，因为没有消息容易被当成没有问题。同一个问题 7 天内不重复告警，除非变得更严重。

可以在 `hostdog ui` 的“每日巡检”页面修改，也可以写进配置：

```json
"inspection": { "hour": 4, "model": "sonnet", "maxBudgetUsd": 0.5, "notes": "tunnel.sh 是我们的运维通道。" }
```

`"hour": null` 表示不自动巡检。`notes` 用来告诉 Agent 这台机器上哪些是正常的，可以减少误报。在我们的测试中，用 Claude Code 每次巡检按 API 价格折合约 0.02 到 0.2 美元。

**巡检会发送什么：** 一份最多约 8 万字符的概况，包括命令行、用户名、IP 地址、公钥指纹、定时任务的命令和文件名，同样会先打码。不会读取 Shell 历史记录和你的文档内容。

**没有发现不等于没有问题。** Agent 只能根据 hostdog 看得到的内容判断，也可能判断错。结果里会列出哪些内容没能检查到。

### 设置 Agent

**Claude Code：** 先运行 `sudo npm install -g @anthropic-ai/claude-code`，再选一种登录方式：

- **Claude 账号**（Pro、Max、Team、Enterprise 订阅，或 Console 账号）：在 `hostdog ui` 的 Agent 页面点“登录”，或在终端运行 `hostdog login`。打开链接并授权，再把授权码贴回来。
- **API Key：** 在 `setup` 或 Agent 页面填写。

登录由官方 Claude Code 完成，凭据由它保存在 `/var/lib/hostdog/agent/`，hostdog 不保存。请只登录你自己的账号，用量计入你的订阅额度；Anthropic 不允许第三方工具替他人使用订阅账号，详见[官方说明](https://code.claude.com/docs/en/legal-and-compliance)。单次费用上限由 `agent.maxBudgetUsd` 控制。

**Pi：** 运行 `sudo npm install -g @earendil-works/pi-coding-agent`。Pi 需要 Node.js 22.19 以上，hostdog 也必须用该版本运行。把 `agent.model` 设为 `provider/id`，并把密钥写进 `agent.env`。使用本地模型时，在 `/var/lib/hostdog/agent/.pi/agent/models.json` 中描述接口：

```json
{ "providers": { "local": { "baseUrl": "http://127.0.0.1:8080/v1", "api": "openai-completions", "apiKey": "none", "models": [{ "id": "my-model" }] } } }
```

**思考强度：** 在 Agent 页面选择，或设置 `agent.effort`。越高判断越仔细，但更慢、用量更高。Claude Code 可用 `low`、`medium`、`high`、`xhigh`、`max`；Pi 可用 `off`、`minimal`、`low`、`medium`、`high`、`xhigh`。留空用默认值。每日巡检也用这个设置。如果研判因此超出费用上限，请调高 `agent.maxBudgetUsd`。

Agent 必须安装在只有 root 可写的位置。如果其他用户能替换该文件，hostdog 会拒绝运行它。

## 在浏览器中设置

`hostdog ui` 会打开一个本机页面，可查看状态、告警趋势、Agent 研判和每日巡检，设置告警渠道和 Agent，并开关规则。支持深色和浅色主题、手机屏幕。它会给出一个只能用一次的链接。

页面只监听 `127.0.0.1`。服务器在远程时，先在自己的电脑上运行下面的命令，再在本地浏览器打开链接：

```bash
ssh -L 8377:127.0.0.1:8377 用户名@服务器地址
```

如果你用的是 [code-server](https://github.com/coder/code-server)，在它的终端里运行下面的命令，不需要 SSH：

```bash
hostdog ui --code-server
```

这会额外放行你的 code-server 域名，必须是 HTTPS，并且仍然需要一次性链接。通过同一个 code-server 打开的网页应用与它同源，请不要在里面运行不可信的应用。

闲置 15 分钟后自动关闭。已保存的密钥可以替换，但页面上读不出来。保存后会重启服务；如果启动失败，会恢复原设置。请不要通过公网代理暴露这个页面。

### 让网页一直开着

装成系统服务后，可以让网页一直开着，地址固定，能存为书签：

```bash
hostdog ui enable                  # 用 code-server 时：hostdog ui enable --code-server
```

它会给出一个设置密码的链接，24 小时内有效，只能用一次。以后用这个密码登录，每个浏览器登录后 30 天内不用再输。网页随服务器启动，更新后也不用重新登录。

| | |
|---|---|
| 修改密码、退出登录 | 网页右上角的钥匙图标 |
| 忘记密码 | 运行 `hostdog ui password`，获取新链接 |
| 关闭网页 | `hostdog ui disable` |

它仍然只监听 `127.0.0.1`，所以还是要通过上面的 SSH 隧道或 code-server 访问。连续输错 5 次后，每次再试都要等待，从 30 秒逐步增加到 15 分钟，同时会发出告警。

## 配置文件

配置文件是 `/etc/hostdog/config.json`，修改后运行 `sudo systemctl restart hostdog` 生效；用 `hostdog run` 在前台运行时会自动生效。所有设置都可省略；写错名称会直接报错。

```json
{
  "lang": "zh",
  "minNotify": "medium",
  "channels": [
    { "type": "feishu", "url": "https://open.feishu.cn/open-apis/bot/v2/hook/...", "secret": "签名密钥" },
    { "type": "webhook", "url": "https://example.com/hook", "secret": "用于签名，见 X-Hostdog-Signature 请求头" }
  ],
  "agent": { "backend": "claude", "path": "/usr/bin/claude", "model": "haiku", "effort": "medium", "auth": "apiKey", "env": { "ANTHROPIC_API_KEY": "..." }, "maxPerHour": 20, "maxBudgetUsd": 0.1 },
  "collectors": { "files": { "paths": ["/var/www/html/*.php"] } },
  "rules": { "disable": ["ssh-new-source"] },
  "digestHour": 9,
  "retentionDays": 30,
  "updateCheck": true
}
```

### 自定义规则

把 JSON 文件放进 `/etc/hostdog/rules.d/`。与内置规则 id 相同时会覆盖内置规则。全部内置规则见 [`rules/default.json`](rules/default.json)。

```json
[
  {
    "id": "backup-dir-exec",
    "title": "从备份目录启动了程序",
    "severity": "high",
    "event": "process.start",
    "when": { "all": [
      { "field": "exe", "op": "prefix", "value": "/srv/backup/" },
      { "not": { "field": "uid", "op": "eq", "value": 0 } }
    ] },
    "dedupeBy": ["exe"]
  }
]
```

可用操作符：`eq`、`in`、`prefix`、`regex`、`exists`、`gte`、`lte`，用 `all`、`any`、`not` 组合。`threshold` 和 `after` 用于按时间计数。正则匹配的是攻击者可控的文本，请避免 `a.*b.*c` 这类写法，改用 `.{0,100}` 这样的有限间隔。

## 如何保护自身

- 服务以专用用户运行，只有两项用于读取的特权（`CAP_DAC_READ_SEARCH`、`CAP_SYS_PTRACE`），并受 systemd 沙箱限制。能改动其他进程的系统调用已被禁用。
- 程序会复制到只有 root 可写的 `/opt/hostdog`。npm 目录往往普通用户可写，直接运行其中的代码会让该用户有机会接管服务。
- Agent 没有任何工具，也拿不到上述特权。证据按不可信数据传入，输出必须符合固定格式。
- 设置页面只在运行 `hostdog ui` 时打开，运行过 `hostdog ui enable` 才会一直开着。网页服务以 `hostdog` 用户运行，只有一个负责保存设置和安装更新的小进程保留 root 权限。
- 没有运行时依赖，也没有安装脚本。

威胁模型见 [SECURITY.md](SECURITY.md)（英文）。

## 开发

```bash
npm ci
npm test              # 需要 Node.js 22.18 以上
npm run typecheck
npm run build && node dist/cli.js run     # 前台运行，直接打印告警
CI=true node test/service/check.mjs       # 会真的安装系统服务，只能在用完即弃的机器上运行
```

新增告警渠道改 `src/notify/channels.ts`，新增 Agent 改 `src/agents/backends.ts`，采集器实现 `src/types.ts` 中的 `Collector` 接口。设置页面是 `web/` 中的原生 JavaScript，服务端在 `src/ui/`。

## 许可证

Apache-2.0
