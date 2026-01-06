# Wireshark CTF Agent

一个面向 **CTF/取证** 的 PCAP 自动分析 Agent，在 Docker 沙箱中安全执行所有分析操作。

## 特性

- **Docker 沙箱隔离**：所有命令/脚本都在容器内执行，宿主机仅运行 docker run/exec
- **安全限制**：默认禁网、只读根文件系统、CPU/内存/PIDs 资源限制
- **LLM 驱动**：支持 OpenAI-compatible API（DeepSeek、OpenAI 等），LLM 负责推理和规划
- **深度流量预分析**：自动执行协议分层统计、HTTP 请求提取、POST 参数解析、TCP 流跟踪等
- **自动 Flag 提取**：从命令输出中自动识别 flag 格式
- **防空转机制**：重复失败命令、重复同输出命令会被拦截

---

## 快速开始

### 1) 构建镜像

```bash
docker build -t wireshark-ctf-agent:latest .
```

### 2) 准备 workspace

把题目附件（pcap/zip/说明）放到 `./workspace/`，或用 `--inputs` 自动复制进去。

### 3) 运行

```bash
# 基本用法
python run.py "题目描述"
python run.py 题目名 "题目描述"

# 带输入文件
python run.py 第一题 "给了一个 pcapng，找 flag" --inputs ./attach.pcapng
```

### 4) 配置 LLM（推荐）

```bash
export LLM_BASE_URL="https://api.deepseek.com"
export LLM_API_KEY="YOUR_KEY"
export LLM_MODEL="deepseek-chat"
python run.py 第一题 "..."
```

---

## CLI 参数

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `--workspace` | `./workspace` | 宿主机工作目录（挂载到容器 /workspace） |
| `--image` | `wireshark-ctf-agent:latest` | Docker 镜像名 |
| `--inputs` | - | 输入文件/目录（可多个，自动复制到 workspace） |
| `--allow-network` | false | 允许容器联网 |
| `--writable-root` | false | 允许写容器根文件系统 |
| `--max-steps` | 45 | 最多迭代步数 |
| `--timeout` | 25 | 单步命令超时（秒） |
| `--cpus` | 1.0 | CPU 限制 |
| `--memory` | 1g | 内存限制 |
| `--pids-limit` | 256 | 进程数限制 |
| `--llm-base-url` | `$LLM_BASE_URL` | OpenAI-compatible base url |
| `--llm-api-key` | `$LLM_API_KEY` | API key |
| `--llm-model` | `$LLM_MODEL` | Model name |
| `--temperature` | 0.2 | LLM temperature |
| `--max-tokens` | 4000 | LLM max_tokens |

---

## 架构

### 核心组件

```
run.py                      # 入口：解析参数、创建沙箱和 Agent
agent/
├── agent.py                # SandboxAgent：主循环，执行 LLM 规划的动作
├── session.py              # RunSession：命令执行、日志记录、自动 flag 提取
├── docker_executor.py      # DockerSandbox：容器管理和命令执行
├── planner.py              # LLMPlanner/RulePlanner：决定下一步动作
├── llm.py                  # OpenAI-compatible API 客户端
├── safety.py               # RepeatBlocker：防止无限循环
├── state.py                # AgentConfig/StepRecord：配置和状态
└── ctf_utils.py            # Flag 提取等工具函数
```

### Agent 动作类型

| 动作 | 说明 |
|------|------|
| `RUN` | 在容器内执行 shell 命令 |
| `READ` | 读取容器内文件 |
| `WRITE` | 写入容器内文件 |
| `PY` | 执行 Python 代码 |
| `THINK` | 记录推理过程（不执行操作） |
| `ANSWER` | 提交最终答案 |

### 数据流

1. 用户提供任务描述和 PCAP 文件
2. Agent 启动：创建容器、执行深度流量预分析
3. LLM 根据预分析结果和任务描述规划下一步动作
4. Agent 执行动作，记录结果，检测 flag
5. 循环直到找到 flag 或达到最大步数
6. 导出日志到 workspace

### 安全机制

- **容器隔离**：无网络、dropped capabilities、资源限制
- **RepeatBlocker**：防止重复执行失败命令
- **guard_command**：自动为危险命令添加限制（如 tshark -c 800）
- **只读根文件系统**：仅 /workspace 和 /tmp 可写

---

## 运行日志

每次运行会在工作目录下生成日志：

```
workspace/.agent_run/<container>/
├── history.md          # 解题日志
├── history.json        # 结构化日志
├── context.txt         # 当次上下文摘要
└── steps/
    ├── step_XX_run_stdout.txt
    └── step_XX_run_stderr.txt
```

预分析产物：

```
workspace/work/
└── http_export/        # 导出的 HTTP 对象
```

---

## Bootstrap 预分析

Agent 启动时会自动执行深度 PCAP 分析：

1. **capinfos**：流量概况统计
2. **协议分层统计**：`tshark -z io,phs`
3. **HTTP 请求列表**：方法、主机、URI、长度
4. **导出 HTTP 对象**：自动提取传输的文件
5. **检查脚本文件**：扫描 PHP/ASP/JSP 等
6. **提取 POST 参数**：表单参数名和值
7. **提取 POST 原始数据**：用于 webshell 分析
8. **跟踪 TCP 流**：完整请求+响应内容
9. **提取 HTTP 响应体**：响应数据分析
10. **检查其他协议**：FTP/SMTP/DNS/ICMP
11. **关键词搜索**：flag/ctf/key/password/secret

这些预分析结果会作为上下文提供给 LLM，帮助其快速定位关键信息。

---

## 容器环境

基于 Ubuntu 22.04，预装工具：

- **网络分析**：tshark, wireshark-common, capinfos
- **文件处理**：file, xxd, unzip, tar, gzip, bzip2, xz-utils
- **文本处理**：grep, sed, gawk, ripgrep, jq
- **开发工具**：python3, python3-pip, git

---

## 示例

### 分析 webshell 流量

```bash
python run.py webshell "分析流量包，找到 webshell 通信内容，提取 flag" \
    --inputs ./traffic.pcapng
```

### 分析 HTTP 文件传输

```bash
python run.py file_transfer "流量包中有文件传输，找到隐藏的 flag" \
    --inputs ./capture.pcap
```

### 无 LLM 模式（使用规则规划器）

```bash
python run.py "分析这个流量包" --inputs ./data.pcapng
# 不设置 LLM 环境变量时，使用 RulePlanner
