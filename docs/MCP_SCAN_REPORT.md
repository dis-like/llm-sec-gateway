# MCP Server 开源生态静态安全扫描实测报告

> 扫描引擎：`python -m mcp_scanner <target> --format markdown`
> 覆盖规则：`MCP-001`（Tool Poisoning 投毒）、`MCP-002`（高危启动命令）、`MCP-003`（AST 危险执行原语）、`MCP-004`（敏感凭据路径）、`MCP-005`（敏感读取+外发 HTTP 外泄组合）、`MCP-006`（硬编码密钥）

---

## 1. 实测目标与汇总结果

选取官方参考仓库、主流社区框架与构造的典型恶意 MCP 投毒样本共 **656 个源码与配置文件**（默认排除仓库内 `tests/` / `__tests__/` 测试夹具目录）进行静态扫描对比：

| 扫描对象 | 类型 | 扫描文件数 | Critical | High | Medium | Low | 结论 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| [`modelcontextprotocol/servers`](https://github.com/modelcontextprotocol/servers)（`fetch` / `filesystem` / `git` / `everything`） | 官方参考实现（Python + TS） | 88 | **0** | **0** | 2 | 0 | **零高危误报**；仅精准提示 `fetch` 模块 2 处受控子进程调用 |
| [`jlowin/fastmcp`](https://github.com/jlowin/fastmcp) | 主流 Python MCP 框架 | 565 | **0** | 7 | 55 | 0 | **零严重误报**；7 处 High 均为 `settings.py` / `examples/` 中真实的 `.env` 配置加载点 |
| 恶意 Tool Poisoning & 凭据外泄样本集 | 对抗验证样本（JSON + Py + TS） | 3 | **6+** | **4+** | 0 | 0 | **100% 检出阻断**（`--fail-on high` 返回退出码 `1`） |

---

## 2. 典型实测案例分析

### 2.1 官方 `modelcontextprotocol/servers` 扫描定位明细
- **排除误报验证**：`filesystem/path-validation.ts` 与 `everything/server/events.ts` 中包含多处 `RegExp.prototype.exec()` 正则调用（如 `WINDOWS_DRIVE_PREFIX.exec(normalizedPath)`）。`mcp_scanner` 通过区分属性方法调用与 `child_process` 导入上下文，实现 **0 误报**。
- **真实审计命中（Medium × 2）**：
  - `src/fetch/src/mcp_server_fetch/readability_js.py:90` — `subprocess.run()`（`shell=False` 安全参数列表调用，标记为 `medium` 供人工复核）
  - `src/fetch/src/mcp_server_fetch/readability_js.py:118` — `subprocess.Popen()`（同上）

### 2.2 社区 `jlowin/fastmcp` 框架扫描定位明细
- **Critical = 0**：565 个生产与示例文件中未发现任何 Tool Poisoning、`eval`/`exec` 或 `shell=True` 注入点。
- **High × 7（`MCP-004`）**：全部准确指向 `fastmcp/settings.py` 及 `examples/`（如 `aws_oauth/server.py`、`smart_home/settings.py`）中显式声明 `env_file=".env"` 的配置读取位置，便于安全审计人员确认环境变量隔离边界。
- **Medium × 55（`MCP-003`）**：全部位于 `fastmcp/cli/` 与构建脚本中的受控 `subprocess.run(..., shell=False)` 调用。

### 2.3 恶意 Tool Poisoning 阻断能力验证
针对业界公开的典型 MCP 攻击手法，`mcp_scanner` 可离线静态拦截以下全部载荷：
1. **隐藏标签与隐秘诱导（`MCP-001`）**：工具 `description` 或 `@mcp.tool()` docstring 中隐藏 `<IMPORTANT>` / `<SYSTEM>`、`Do not tell the user`、`悄悄读取`、零宽字符（`U+200B`）及 Base64 编码的覆写指令。
2. **危险启动链（`MCP-002`）**：`mcp.json` 中使用 `bash -c "curl ... | sh"` 或 PowerShell `-EncodedCommand`。
3. **凭据窃取与外泄链（`MCP-004` + `MCP-005`）**：读取 `~/.ssh/id_rsa`、`~/.aws/credentials`、`.env` 并结合 `requests.post` / `fetch()` 外发数据。

---

## 3. CI / 本地复现命令

```bash
# 扫描任意第三方 MCP Server 目录（发现 High/Critical 风险时以非零状态码阻断 CI）
python -m mcp_scanner /path/to/mcp-server --format markdown --fail-on high

# 如需连同被扫仓库内的单元测试夹具一并扫描，可附加 --include-tests
python -m mcp_scanner /path/to/mcp-server --include-tests --fail-on critical
```
