# VeriGate

> **Deterministic formal verification gate for AI-generated Python code.**  
> 用数学证明而非“凭感觉”，为 AI 生成代码把好最后一道质量与安全门禁。

[![CI](https://github.com/haojieyang0517/VeriGate/actions/workflows/ci.yml/badge.svg)](https://github.com/haojieyang0517/VeriGate/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Z3 SMT](https://img.shields.io/badge/Solver-Z3%20SMT-22c55e)](https://github.com/Z3Prover/z3)
[![MCP Ready](https://img.shields.io/badge/MCP-35%20Tools-38bdf8)](./mcp_config.example.json)
[![Version](https://img.shields.io/badge/Release-v4.0.0-a855f7)](https://github.com/haojieyang0517/VeriGate)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

---

## 为什么需要 VeriGate？

AI 编码（Vibe Coding）让代码生成达到了机器速度，但代码审查与验证依然停留在人工和抽样单元测试时代：
- 单元测试只能证明“测过的 100 个输入没出错”，**无法证明无穷输入空间里没有隐藏漏洞**；
- AI 在写代码和规约时经常引入边界 off-by-one、重复索引、`NaN` 穿透、平凡常量桩作弊、幻觉第三方依赖（Slopsquatting）、`asyncio` 死锁与浮点灾难性抵消。

**VeriGate** 是一套**纯本地、零 LLM API 依赖、严格只读**的 Python 形式化代码质检与数学门禁平台，吸收了 [Beneficial-AI-Foundation/vericoding](https://github.com/Beneficial-AI-Foundation/vericoding) 与论文 *A Benchmark for Vericoding (arXiv:2509.22908)* 的核心工程方法，将 **SMT 符号执行（Z3/CrossHair）+ 快速属性测试（Hypothesis）+ 符号代数（SymPy）+ 高精度数值参照（mpmath）+ 静态安全分析 + in-toto 密码学存证** 整合进一套开箱即用的 CLI、本地 Web UI 和 MCP Server。

---

## 核心架构

```mermaid
flowchart TD
    A[待测 Python 文件 / 外部工程目录 / AI 粘贴代码] --> B[L0 防作弊与静态安全门禁<br/>AST 预检 · 验证器防篡改 · 平凡桩拦截]
    B --> C{验证模式}
    C -->|单文件/算法规约| D[P2 Hypothesis 毫秒级快速前置<br/>Plausible 思路 · 自动缩减最小反例]
    D -->|前置通过| E[L1/L2 Z3 + CrossHair 符号求解<br/>+ 反例 100% 实测复现 + L2.5 隐藏 Postamble]
    C -->|外部工程只读体检| F[8 维全栈只读引擎<br/>L1 符号 · 污点 · ReDoS · SymPy · Async · 供应链 · 密钥 · 死代码]
    C -->|重构/数学专项| G[等价性对比 diff-equiv · 蜕变测试 · AST 变异测试<br/>有状态模型检测 · 动态规约挖掘 · mpmath 数值稳定性]
    E --> H[双层归一化评分 0-100 + FailureCollector 归因 + Hash 增量缓存]
    F --> H
    G --> H
    H --> I[多形态输出<br/>终端 · Markdown · JSON/JSONL · SARIF 2.1.0 · 交互式 HTML · pytest 回归 · in-toto 签名收据]
```

---

## 核心能力矩阵

| 类别 | 功能 | CLI 命令 | 核心技术与价值 |
| :--- | :--- | :--- | :--- |
| **形式化验证** | 单文件契约验证 | `verify` | L0 防作弊 + Hypothesis 快速前置 + Z3/CrossHair + 隐藏 Postamble；支持 `--spec self` 自包含 `@icontract` |
| **形式化验证** | 基准对比评测 | `benchmark` | 内置 14 个正/反/作弊样本，输出双层 0–100 总分、5 档评级、`spec_hash/code_hash` 增量缓存 |
| **形式化验证** | 规约质量体检 | `audit-spec` | **Vacuity Check**（证明前置条件不矛盾）+ 通用平凡解探测（防 `LC0033` 类弱规约漏洞） |
| **形式化验证** | 无界演绎证明插件 | `backends` / `prove` | 插件化接入 **Dafny**（支持导出 `.smt2` 证明存证）与 **Nagini**（Viper/Z3） |
| **无需手写规约** | 语义等价性检查 | `diff-equiv` | 对比重构/AI 改写前后两份代码，自动用 Hypothesis + Z3 `diffbehavior` 抓分歧反例 |
| **无需手写规约** | 蜕变测试引擎 | `metamorphic` | 幂等性、置换不变性、单调性、平移协变、往返可逆性 5 类通用数学对称性检验 |
| **无需手写规约** | 动态不变量挖掘 | `mine-spec` | Daikon 思路，从执行轨迹中自动反推并输出可用的 `@icontract.ensure` 规约草稿 |
| **无需手写规约** | 有状态模型检测 | `stateful` | 基于 Hypothesis `RuleBasedStateMachine` 发现类的多步调用序列 Bug 并缩减至最短序列 |
| **工程安全体检** | 一键 8 维全栈只读体检 | `audit-all` / `scan` | 严格只读不改目标工程；支持 `--git-diff HEAD~1` 增量门禁与 SARIF 2.1.0 |
| **工程安全体检** | AST 污点分析 | `taint` | 追踪不可信输入（Source）流向 `eval`/`subprocess`/`open`/`execute`（Sink）的危险链 |
| **工程安全体检** | AI 幻觉包 / 供应链 | `supply-chain` | 检测未声明幽灵依赖，支持 `--check-pypi` 拦截 404 幻觉包与 `<30天` 新抢注 Slopsquatting 包 |
| **工程安全体检** | `asyncio` 死锁与阻塞 | `async-check` | 锁序有向图环路检测、事件循环同步阻塞调用、漏 `await` 协程、裸 `acquire()` 检查 |
| **工程安全体检** | 密钥泄漏 & 死代码 & 暗雷 | `secrets` / `dead-code` / `pitfalls` | 高熵密钥扫描；死代码扫描；裸 `open()` 泄漏、可变默认参数、闭包晚绑定、浮点 `==`、Pandas 链式赋值 |
| **老项目落地** | 历史基线对比 & 自动修复 | `audit-all --baseline` / `fix` | 冻结历史存量问题只拦新增回归；`fix --dry-run / --apply` 生成标准 diff 安全自动修复 |
| **v1.0 运行时 & 自愈** | AI Agent Z3 防火墙 | `policy-audit` / `policy-check` / `FormalPolicyGuard` | 策略上线前 Z3 找漏洞；Agent 调工具前毫秒级硬拦截 + 签发 HMAC 决策收据 |
| **v1.0 运行时 & 自愈** | 生产影子护盾 & 反例录制 | `@shadow_guard` / `@shadow_compare` | 线上零侵入守卫不变量、安全降级、自动录制真实生产反例并一键重放验证 |
| **v1.0 运行时 & 自愈** | CEGIS 反例自愈闭环 | `repair` | 离线生成锁死 Spec 的 Repair Packet；接入本地 Ollama/OpenAI 自动循环修到数学通过 |
| **v2.0 Vibe-to-Vericode** | 一键驯化 AI 编辑器 | `init-vibe` | 自动生成 `AGENTS.md` / `CLAUDE.md` / `.cursorrules` / `.mcp.json` / Hooks / 默认安全策略 |
| **v2.0 Vibe-to-Vericode** | 人话编译锁定数学契约 | `specify` / `check-spec-lock` | 中英文自然语言 → SHA-256 防篡改 `.verispec.json` + `@icontract` 骨架 + Z3 Vacuity 体检 |
| **v2.0 Vibe-to-Vericode** | 防 AI 偷偷改坏代码 | `vibe-diff` | 拦截 AI 删断言/删契约/删鉴权装饰器、Scope Drift、Slopsquatting 幻觉包及 Z3 行为漂移 |
| **v2.0 Vibe-to-Vericode** | Web/SaaS 安全不变量体检 | `web-audit` | 只读扫描 FastAPI/Flask/Django 裸奔写接口、IDOR 越权、开放 CORS、Debug 开启与负金额漏洞 |
| **v2.0 Vibe-to-Vericode** | Vibe Gate 交互驾驶舱 | `ui` | 本地 Web UI 新增人话编译规约、Web 体检及一键复制 CEGIS 修复提示词回 Cursor/Claude |
| **v3.0 全栈零死角** | 状态机 & 工作流模型检测 | `fsm-check` | 检测业务状态机/Agent 流程死锁、不可达僵尸状态与禁区路径，输出最短反例与 Mermaid 图 |
| **v3.0 全栈零死角** | API 契约破坏性变更门禁 | `api-contract` | 对比 OpenAPI JSON 或 FastAPI/Pydantic 源码，拦截删端点、新增必填项、删响应字段与类型漂移 |
| **v3.0 全栈零死角** | TypeScript/React 契约守卫 | `ts-audit` | 零 Node 依赖扫描前端 `NEXT_PUBLIC_` 密钥外泄、XSS、`@ts-ignore`/`as any` 绕过与 npm 仿冒包 |
| **v3.0 全栈零死角** | GitHub PR 信任护照 | `pr-gate` | 一键聚合全栈门禁输出 PR Markdown 审查卡片、HMAC 存证徽章与一键粘贴 CEGIS 修复指令 |
| **v4.0 实时与并发** | 并发竞态与双花/超卖检测 | `race-check` | AST 检测跨 `await` TOCTOU / 无锁 ORM 读写 / 全局变量竞态，内置多线程齐射复现双花反例 |
| **v4.0 实时与并发** | 编辑器实时波浪线 LSP | `lsp` | 零依赖内置 LSP 3.17 Server，保存即推送红波浪线诊断与悬停反例卡片到 VS Code / Cursor / Neovim |
| **数学与性能** | SymPy 符号代数 | `sympy-check` | 代数恒等式证明 + 除法极点 / `sqrt` / `log` 定义域符号求解 |
| **数学与性能** | 浮点数值稳定性 | `numerical` | 50 位高精度 `mpmath` 对比 `float64`，量化灾难性抵消丢失比特数并给出 Herbie 风格改写建议 |
| **数学与性能** | ReDoS & Big-O 复杂度 | `complexity` | `re._parser` 静态 ReDoS 灾难回溯扫描 + 翻倍输入规模拟合时间复杂度阶数 |
| **工程治理** | AST 变异测试 | `mutate` | 进程隔离超时防死循环，计算规约杀伤率（Mutation Score） |
| **工程治理** | 密码学存证 & 回归导出 | `attest` / `verify-receipt` / `export-tests` | 签发与核验 **in-toto v1 + HMAC-SHA256** 防篡改收据；反例一键转 `pytest` 回归测试 |
| **开发者体验** | Watch / Hook / Web UI / MCP | `watch` / `install-hook` / `ui` / `mcp` | 保存自动复检、Git `pre-commit` 一键安装、本地浏览器控制台、20 工具标准 stdio MCP Server |

---

## 快速安装

要求：**Python 3.10+**（无需安装 .NET / Java / Rust 即可运行全部核心能力）。

```bash
# 方式一：直接从 GitHub 一键安装全局 `verigate` 命令
pip install git+https://github.com/haojieyang0517/VeriGate.git

# 方式二：本地源码可编辑安装
git clone https://github.com/haojieyang0517/VeriGate.git
cd VeriGate
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"   # Windows
# source .venv/bin/activate && pip install -e ".[dev]"  # macOS / Linux
```

---

## 快速上手

以下命令均可通过 `python -m verigate`（或 `python -m vericheck`）运行。

### 1. 启动本地交互式 Web UI 控制台（推荐新手试用）
```bash
python -m verigate ui
# 浏览器打开 http://127.0.0.1:8765
# 支持：粘贴代码验证 / 外部工程只读全栈体检 / 重构等价性对比 / 浮点与代数实验室
```

### 2. 一键运行内置 14 样本基准评测
```bash
python -m verigate benchmark \
  --md-out reports/benchmark.md \
  --json-out reports/benchmark.json \
  --jsonl-out reports/benchmark_qa.jsonl \
  --sarif-out reports/benchmark.sarif \
  --html-out reports/benchmark.html
```

### 3. 对任意外部 Python 工程执行 8 维全栈只读体检
```bash
# 严格只读，绝不修改目标工程任何文件
python -m verigate audit-all /path/to/your_project \
  --check-pypi \
  --html-out reports/project_audit.html \
  --sarif-out reports/project_audit.sarif \
  --attest-out reports/project_audit.attestation.json

# 仅扫描最近一次提交变更的函数（CI 增量门禁）
python -m verigate scan /path/to/your_git_repo --git-diff HEAD~1 --sarif-out reports/diff.sarif
```

### 4. 单文件形式化验证与规约挖掘
```bash
# 使用内置算法规约
python -m verigate verify samples/binary_search_bug_boundary.py --spec binary_search

# 使用代码内自带的 @icontract 契约
python -m verigate verify samples/self_contained_clamp.py --spec self

# 零人工从执行轨迹反推 @icontract 规约草稿
python -m verigate mine-spec samples/sort_good.py --func sort_list
```

### 5. 重构等价性、蜕变测试、有状态模型检测与变异测试
```bash
# 重构等价性检查（无需手写规约）
python -m verigate diff-equiv samples/sort_good.py samples/sort_bug_drop_dup.py --func sort_list

# 蜕变测试
python -m verigate metamorphic samples/sort_good.py --func sort_list --relations idempotent,permutation_invariant,additive_shift

# 有状态类模型检测（自动缩减至最短多步调用序列）
python -m verigate stateful samples/stateful_bank_bug.py --class BankAccount --invariant "self.balance >= 0"

# AST 变异测试（评估规约杀伤率）
python -m verigate mutate samples/binary_search_good.py --spec binary_search
```

### 6. 数学公式、复杂度与安全专项检查
```bash
# 浮点灾难性抵消检测（50 位 mpmath 真值对比）
python -m verigate numerical --expr "sqrt(x + 1) - sqrt(x)"

# SymPy 代数恒等式证明 & 代码奇点分析
python -m verigate sympy-check --identity "(x + 1)**2 - (x - 1)**2 == 4*x"
python -m verigate sympy-check /path/to/math_module.py

# ReDoS 正则扫描 & Big-O 复杂度门禁
python -m verigate complexity samples/sort_good.py --func sort_list --max-order "O(n log n)"

# 硬编码密钥 / 污点分析 / 死代码 / 异步死锁 / 供应链幻觉包
python -m verigate secrets /path/to/project
python -m verigate taint /path/to/project
python -m verigate dead-code /path/to/project
python -m verigate async-check /path/to/project
python -m verigate supply-chain /path/to/project --check-pypi
```

### 7. 密码学存证、回归测试导出、Watch 模式与 Git Hook
```bash
# 签发与核验 in-toto 防篡改存证收据
python -m verigate attest samples/binary_search_good.py --spec binary_search --out reports/receipt.attestation.json
python -m verigate verify-receipt reports/receipt.attestation.json

# 将发现的反例一键导出为 pytest 回归测试套件
python -m verigate export-tests reports/benchmark.json --out tests/test_verigate_regressions.py

# 实时 Watch 模式（保存文件即自动复检）
python -m verigate watch samples/binary_search_bug_boundary.py --spec binary_search

# 为 Git 仓库一键安装 pre-commit 门禁
python -m verigate install-hook /path/to/git_repo --yaml
```

---

## 接入 Coding Agent（MCP Server）

VeriGate 内置零外部编译依赖的标准 **JSON-RPC 2.0 stdio MCP Server**，暴露全部 **20 个形式化验证工具**，可直接接入 Claude Code、Cursor、Windsurf、Antigravity 等任意 MCP 客户端。

参考 [mcp_config.example.json](./mcp_config.example.json)：

```json
{
  "mcpServers": {
    "verigate": {
      "command": "python",
      "args": ["-m", "verigate", "mcp"],
      "cwd": "/path/to/VeriGate"
    }
  }
}
```

---

## 项目结构

```text
VeriGate/
├── verigate.py                 # `python -m verigate` 顶层快捷入口
├── requirements.txt            # 依赖清单
├── mcp_config.example.json     # MCP 客户端接入配置模板
├── LICENSE                     # MIT 开源协议
├── vericheck/                  # 核心引擎包
│   ├── cli.py                  # CLI 主入口
│   ├── models.py               # 验证报告与反例数据结构
│   ├── ast_checker.py          # L0 防作弊与静态安全门禁
│   ├── fast_probe.py           # P2 Hypothesis 毫秒级快速前置层
│   ├── verifier.py             # L1/L2 Z3(CrossHair) 验证 + L2.5 Postamble + Vacuity 体检
│   ├── analytics.py            # 双层评分 + FailureCollector + Hash 增量缓存 + JSONL
│   ├── scanner.py              # 外部工程只读 AST 分诊 + L1 扫描 + Git Diff 增量门禁
│   ├── equiv.py                # 语义等价性检查 (Hypothesis + Z3 diffbehavior)
│   ├── metamorphic.py          # 蜕变测试引擎
│   ├── mutator.py              # AST 变异测试 (子进程超时隔离)
│   ├── sympy_checker.py        # SymPy 符号恒等式与奇点/定义域分析
│   ├── spec_miner.py           # 动态不变量挖掘 (Daikon 思路)
│   ├── stateful.py             # 有状态模型检测 (RuleBasedStateMachine)
│   ├── complexity.py           # ReDoS 正则扫描 & Big-O 复杂度拟合
│   ├── taint.py                # 轻量级 AST 污点分析
│   ├── numerical.py            # 50 位 mpmath 浮点数值稳定性检测
│   ├── supply_chain.py         # AI 幻觉依赖与 Slopsquatting 检测
│   ├── async_checker.py        # asyncio 锁序死锁与事件循环阻塞检测
│   ├── secrets_scanner.py      # 硬编码密钥与高熵凭证扫描
│   ├── dead_code.py            # 死代码与静默吞错扫描
│   ├── attestation.py          # in-toto v1 + HMAC-SHA256 密码学存证
│   ├── test_exporter.py        # 反例自动导出 pytest 回归测试
│   ├── audit_all.py            # 8 维全栈只读体检总编排
│   ├── watcher.py              # 实时文件 Watch 模式
│   ├── hooks.py                # Git pre-commit 门禁安装器
│   ├── sarif.py                # SARIF 2.1.0 导出器
│   ├── html_reporter.py        # 单文件交互式 HTML 仪表盘
│   ├── web_ui.py               # 本地零依赖 Web UI 控制台
│   ├── mcp_server.py           # 20 工具标准 stdio MCP Server
│   ├── specs/                  # 内置算法形式化规约库
│   └── backends/               # 无界演绎证明后端插件 (Dafny / Nagini)
└── samples/                    # 内置正例、AI 暗坑、作弊、有状态与 Dafny 示例
```

---

## 开源协议

本项目基于 [MIT License](./LICENSE) 开源，欢迎自由使用、二次开发与提交 PR。
