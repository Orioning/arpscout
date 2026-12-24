# ArpScout：授权网段 ARP 主机探测工具

ArpScout 用于在**已取得书面授权的 IPv4 二层网络**中发现存活主机，并将结果保存为 JSON 或 CSV。Linux 支持主动 ARP 探测和被动监听；Windows 使用系统 `SendARP` API 主动探测，不需要安装 Npcap。

> **授权声明：**仅可在你本人或所在组织已明确授权的网络中使用。范围文件和审计日志是降低误操作风险的措施，不能代替书面授权。扫描可能触发网络监控告警；请遵守组织制度、项目规则和适用法律。

## 功能与限制

- 枚举 IPv4 网卡及其 IP、掩码和 MAC 地址。
- 支持单个 IPv4 地址、CIDR 网段、起止地址范围和逗号分隔的目标。
- 主动扫描和被动监听都必须提供授权范围文件；超出范围的主动目标会被拒绝，被动结果只保留范围内地址。
- 记录扫描参数、操作者、范围文件哈希和结果数量到 JSONL 审计日志。
- 输出终端表格、JSON 或 CSV；识别 OUI 厂商、随机化 MAC、IP 冲突和疑似代理 ARP。
- 比较两份 JSON 结果，列出新增、消失和 MAC 变化的地址。

**不支持：**跨三层探测、端口扫描、漏洞利用、IPv6 和 ARP 欺骗。被动监听仅支持 Linux。Windows 的 `SendARP` 结果可能来自操作系统 ARP 缓存，且其系统重试和实际发包行为不由 ArpScout 完全控制。

## 下载预编译版本

从 [GitHub Releases](https://github.com/Orioning/arpscout/releases) 下载对应文件：

| 文件 | 适用平台 |
| --- | --- |
| `arpscout` | Linux x86-64 |
| `arpscout.exe` | Windows x86-64 |
| 同名 `.sha256` 文件 | 对应可执行文件的 SHA-256 校验值 |

Linux 下载后可执行：

```bash
chmod +x ./arpscout
./arpscout --help
```

Windows 可在 PowerShell 中运行：

```powershell
.\arpscout.exe --help
```

未签名的 Windows 程序可能触发 SmartScreen 或杀毒软件提示。请先从本项目 Releases 下载，并使用随附的 SHA-256 文件核对文件完整性；不要在未确认来源时绕过安全提示。

## 从源码安装

需要 Python 3.10 或更高版本。依赖通过 pip 安装；网卡信息使用 `psutil`。

### Linux / macOS（创建虚拟环境或查看帮助）

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
python -m arpscout --help
```

macOS 可用于阅读源码、运行单元测试和查看 CLI 帮助；**V1.0 主动扫描和被动监听后端面向 Linux/Windows，不支持 macOS 扫描**。

### Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install .
python -m arpscout --help
```

如 PowerShell 的执行策略阻止激活脚本，可直接使用虚拟环境解释器：

```powershell
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\python.exe -m arpscout --help
```

## 第一次使用

### 1. 查看网卡

```bash
python -m arpscout list
```

根据输出确认要使用的网卡名称、IPv4 地址、掩码和 MAC 地址。后续命令中的 `-i` 必须填写实际网卡名称，例如 `eth0`、`en0` 或 `以太网`，不要直接照抄示例。

### 2. 准备授权范围文件

复制仓库中的示例并按书面授权内容修改：

```bash
cp scope.example.txt scope.txt
```

范围文件为 UTF-8 文本，每行填写一个 IPv4 地址、CIDR 或起止范围；空行和 `#` 开头的行为注释。以 `!` 开头表示排除地址。示例：

```text
# 以下内容仅为文档示例；请替换为实际获授权网段
192.168.1.0/24
192.168.2.10
192.168.3.20-192.168.3.40
!192.168.1.25
```

主动扫描目标必须完全包含在范围文件授权地址中；若目标中任一地址超出范围，整次扫描会被拒绝。范围文件中的排除地址不会作为主动扫描目标，也不会出现在被动监听结果中。请只把已获授权的范围写入文件。

### 3. 运行主动扫描

Linux 示例：

```bash
python -m arpscout scan \
  -i eth0 \
  -t 192.168.1.0/24 \
  --scope scope.txt \
  --rate 500 \
  --retry 1 \
  --timeout 1 \
  -o result.json
```

Windows PowerShell 示例：

```powershell
python -m arpscout scan `
  -i "以太网" `
  -t 192.168.1.0/24 `
  --scope scope.txt `
  -o result.json
```

`-t/--targets` 支持以下形式，也可以用逗号组合多个目标：

```text
192.168.1.10
192.168.1.0/24
192.168.1.10-192.168.1.30
192.168.1.10,192.168.1.20
```

默认会随机化扫描顺序。Linux 默认速率为 500 pps、重试 1 次、每轮等待 1 秒；可以用 `--rate`、`--retry` 和 `--timeout` 调整，或用 `--no-randomize` 关闭随机顺序。工控或敏感网络应先取得授权并评估影响，采用更低速率；Windows 后端使用线程池调用系统 `SendARP`，这些限速、重试和等待参数不保证能精确控制 Windows 系统的实际发包行为。

### 4. 被动监听（仅 Linux）

被动监听只接收网卡上可见的 ARP 请求和应答，不主动发送探测包。结果仍会按授权范围和排除列表过滤：

```bash
python -m arpscout sniff \
  -i eth0 \
  --scope scope.txt \
  --duration 300 \
  -o passive.json
```

`--duration` 单位为秒。监听结果只代表监听期间、该网卡实际可见的 ARP 流量，不等同于对网段的完整资产盘点。

### 5. 导出 CSV

默认输出文件格式为 JSON。指定 `--format csv` 可导出 CSV：

```bash
python -m arpscout scan \
  -i eth0 -t 192.168.1.0/24 --scope scope.txt \
  --format csv -o result.csv
```

命令运行时会显示终端表格；不指定 `-o` 时不会保存结果文件。CSV 会对以 `=、+、-、@` 等公式起始字符进行转义，以降低在电子表格软件中打开时的公式注入风险。

### 6. 比较两次扫描结果

`diff` 接收两份 JSON 结果文件，不需要网卡或范围参数：

```bash
python -m arpscout diff old.json new.json
python -m arpscout diff old.json new.json -o diff.json
```

结果包含 `added`（新增）、`removed`（消失）和 `mac_changed`（MAC 变化）三组记录。

## 权限与平台说明

| 平台 | 主动扫描 | 被动监听 | 权限与说明 |
| --- | --- | --- | --- |
| Linux | 支持，使用 AF_PACKET 原始套接字 | 支持 | 需要 root 或 `CAP_NET_RAW`。优先按组织的最小权限规范配置；不要给系统 Python 解释器设置文件能力。 |
| Windows 10+ | 支持，调用 `iphlpapi.dll` 的 `SendARP` | 不支持 | 不依赖 Npcap。结果可能来自系统 ARP 缓存；系统自身重试可能影响耗时和实际发包量。 |
| macOS | 不支持 V1.0 扫描后端 | 不支持 | 可用于源码开发和查看帮助，但不能用本工具扫描。 |

Linux 上最直接的方式是在已授权环境中以所需权限执行；例如：

```bash
sudo ./arpscout scan -i eth0 -t 192.168.1.0/24 --scope scope.txt
```

长期使用时应遵循主机和组织的最小权限策略。不要将权限授予通用的系统 Python 解释器。

## 审计、数据与退出码

- `scan` 和 `sniff` 必须提供 `--scope`，并在默认路径 `arpscout-audit.jsonl` 写入审计记录；可通过 `--audit` 指定其他日志路径。
- 审计记录包含操作者、命令参数、范围文件路径及 SHA-256、平台和结果数量。审计日志写入失败时，不会开始扫描。
- `list` 和 `diff` 不执行网络扫描，因此不要求范围文件，也不写扫描审计记录。
- 扫描结果、范围文件和审计日志可能包含敏感资产信息。请限制访问、按项目要求保存，并在不再需要时安全销毁。

退出码：`0` 成功；`1` 运行错误；`2` 参数错误；`3` 目标超出授权范围或范围文件无效；`4` 权限不足或请求了当前平台不支持的被动监听。

## 常见问题

**提示超出授权范围**：检查目标是否完整列在 `--scope` 文件中；确认 CIDR、范围边界及 `!` 排除项。工具会在发现目标不在范围内时拒绝整次主动扫描。

**提示权限不足 / 原始套接字不可用**：Linux 扫描需要 `CAP_NET_RAW` 或 root 权限。请按组织的最小权限规范运行；Windows 则确认目标网卡可用。

**没有发现主机**：确认所选网卡连接到了目标二层网段、目标设备在线且目标 IPv4 地址正确。ARP 探测不能跨路由器工作；Windows 的 `SendARP` 还可能受系统 ARP 缓存和网络状态影响。

**Windows 无法被动监听**：这是当前版本的限制。Windows 仅支持通过系统 `SendARP` API 主动探测。

## 许可证与第三方组件

本项目采用 Apache-2.0 许可证。运行时依赖 `psutil`（BSD-3-Clause）；其余运行时代码使用 Python 标准库。OUI 示例数据仅为少量离线前缀示例，完整 OUI 数据源及其许可需在扩展数据发布时单独确认。PyInstaller 仅用于构建可执行文件，不是运行源码模式的依赖。

更多信息见 [CHANGELOG.md](CHANGELOG.md) 和 [SECURITY.md](SECURITY.md)。
