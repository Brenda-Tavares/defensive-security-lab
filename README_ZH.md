# Defensive Security Lab

> 一个用 Python 编写的可逆勒索软件与键盘记录器实验 —— 旨在理解、检测并防御它们。
>
> [English](README.md) · [Português](README_PT.md) · **中文**

**类型：** 教育性作品集实验 · **维护者：** Brenda Tavares · **最后更新：** 2026-12-27

> **仅在隔离实验环境中运行。** 本仓库中的每个脚本都只应在隔离虚拟机或沙箱中、针对虚构数据运行。不要在你并不拥有或未获得明确测试授权的设备、账户或网络上运行它们。

---

## 1. 问题

勒索软件和键盘记录器通常从两个无助于实战的角度之一被讲授：要么是一个把“加密文件”或“读取按键”当作终点的演示，要么是一个从不展示机制的警告。两者都无法培养能从遥测数据出发进行推理的防御者。

本实验为两种经典威胁弥补了这一缺口。它用可读、精简的 Python 实现文件加密型勒索软件和击键记录器的模拟，让两者保持可逆或可观察，并把每种行为与检测说明、对策及法律边界成对呈现。它作为 DIO 网络安全挑战的实践交付物而构建。

## 2. 设计思路

三项承诺塑造了本仓库：

1. **重点是可逆性，而非破坏。** 勒索软件用 Fernet 原地加密文件并把密钥写入本地 `key.key`，因此每次运行都能撤销。没有支付流程、没有真实敲诈（只有一份明确标注的模拟勒索信）、没有密钥外泄，也没有破坏备份 —— 一个连自己的文件都弄丢的实验学不到任何东西。
2. **每种行为都从防御者视角描述。** 对每个脚本，[`DEFENSE_ZH.md`](DEFENSE_ZH.md) 都会把代码行为映射到 MITRE ATT&CK，列出该行为产生的遥测数据，并把检测假设与已验证规则区分开来。
3. **边界是明确的，而非装饰性的。** 虚构数据、隔离执行、占位邮件配置，以及对 LGPD、GDPR 和巴西《刑法》第 154-A 条的书面分析都是项目的一部分，而不是脚注。

## 3. 解决方案

两个模拟与一份三语防御报告。

### 勒索软件模拟 —— `ransomware-simulation/`

- **`ransomware.py`** —— 仅负责加密。它是一个菜单驱动的命令行工具：选项 1 在 `test_files/` 下查找文件，加载已有 `key.key` 或生成新的 Fernet 密钥，原地加密每个文件，报告文件数量和密钥路径，并提示 `ransom_note.txt`；选项 2 退出。此脚本不包含解密例程。
- **`decrypt.py`** —— 独立的恢复脚本。它提示输入 `key.key` 路径，相对于自身位置解析 `test_files/`，解密普通文件，跳过符号链接、`.key` 文件以及与密钥不匹配的密文。
- **`ransom_note.txt`** —— 一份静态且明确标注为模拟的勒索信。它说明虚构的加密事件以及如何用本地密钥恢复，不要求任何付款。`ransomware.py` 会在加密结束时打印其路径。
- **`test_files/`** —— 两个虚构样本：`confidential_data.txt` 和 `passwords.txt`。它们以**演示运行产生的 Fernet 密文**形式提交，以便在仓库中直接看到加密器的输出；其明文带有明确的 “FICTIONAL SAMPLE ONLY / DO NOT USE IN PRODUCTION” 声明。匹配的密钥保存在本地并被 gitignore，不会发布 —— 参见[解密仓库中已提交的样本](#解密仓库中已提交的样本)。

活动说明还提到勒索信息（ransom message）。`ransom_note.txt` 以静态、非勒索的教育性产物满足该项要求：脚本不会把它写入目标文件夹，信中明确不要求付款。命令行工具在加密后打印其路径（“Read the simulated ransom note: ransom_note.txt”）。

### 键盘记录器模拟 —— `keylogger-simulation/`

- **`keylogger.py`** —— 一个 `pynput.keyboard.Listener` 把键入的字符追加到当前工作目录的 `log.txt`。空格、回车、Tab、退格和 Esc 被映射为可读标记；修饰键被忽略。它没有持久化机制，进程结束即停止。
- **`keylogger.pyw`** —— 保存为 `.pyw` 的相同代码。在 Windows 上，用 `pythonw` 启动或双击运行时它会抑制控制台窗口。它不是独立实现，在 Linux 或 macOS 上没有效果。
- **`keylogger_email.py`** —— 相同的捕获思路，但按键进入内存字符串而非文件，并且递归的 `threading.Timer` 每 60 秒调用一次 `send_email()`。非空缓冲区通过 `smtplib.SMTP("smtp.dominio.com", 587)` + `starttls()` + `login()` 发送，然后清空。主机、地址和密码都是占位符；在有人修改之前，脚本无法外泄任何内容。
- **`keylogger_email.pyw`** —— 邮件变体的 `.pyw` 副本。

### 技术防御报告 —— `DEFENSE_ZH.md`

配套文档（另有 [English](DEFENSE.md) 和 [Português](DEFENSE_PT.md) 版本），按四大支柱组织：

1. **背景与教育目的** —— 目标、隔离执行环境、伦理。
2. **MITRE ATT&CK 映射** —— T1056.001、T1048.003、T1486、T1083 和 T1059.006。
3. **攻击向量与对策（蓝队）** —— 捕获、外泄、隐藏和加密向量，以及遥测与纵深防御控制。
4. **风险分析与法律合规** —— LGPD / GDPR 与巴西《刑法》第 154-A 条。

### 范围覆盖

| 活动条目 | 本仓库中的内容 | 位置 |
|---|---|---|
| 模拟勒索软件 —— 测试文件 | 两个虚构样本，以演示运行后的加密形式提交 | `ransomware-simulation/test_files/` |
| 模拟勒索软件 —— 加密 | Fernet 原地加密、本地密钥、命令行菜单 | `ransomware-simulation/ransomware.py` |
| 模拟勒索软件 —— 解密 | 独立恢复脚本，与加密器分离 | `ransomware-simulation/decrypt.py` |
| 模拟勒索软件 —— “勒索”信息 | 静态模拟勒索信，包含恢复步骤且无付款要求；加密后显示路径 | `ransomware-simulation/ransom_note.txt`、`ransomware.py` |
| 模拟键盘记录器 —— 捕获到 `.txt` | `pynput` 监听器追加写入 `log.txt` | `keylogger-simulation/keylogger.py` |
| 模拟键盘记录器 —— 更隐蔽 | `.pyw` 副本（Windows 上无窗口）；邮件变体仅保留内存缓冲区 | `keylogger.pyw`、`keylogger_email.py`、`keylogger_email.pyw` |
| 模拟键盘记录器 —— 自动邮件发送 | `threading.Timer` 每 60 秒 → SMTP 587 + STARTTLS（占位符） | `keylogger-simulation/keylogger_email.py` |
| 防御反思 | MITRE ATT&CK、蓝队控制、法律分析 | `DEFENSE_ZH.md`（另有 EN / PT） |
| 带 README / 可选 `/images` 的公开仓库 | 三语 README；无 `/images` 文件夹 | `README.md`、`README_PT.md`、`README_ZH.md` |

### 该练习展示了什么

- **防御框架下的攻击机制** —— 文件加密与密钥处理、键盘事件捕获与定时外泄；代码足以理解机制，而不是武器化样本。
- **检测思维** —— 每种机制都与 ATT&CK 以及蓝队实际可查询的遥测数据相关联。
- **法律素养** —— 数据保护与计算机犯罪边界被视为工程交付物的一部分。
- **文档纪律** —— 各项声明都对照源码核验，缺口被明确命名，材料以三种语言发布。

## 4. 技术栈

| 层 | 技术 | 说明 |
|---|---|---|
| 语言 | Python 3 | 在本地 Python 3.14.2 环境中实际运行；仓库未固定运行时版本 |
| 加密 | `cryptography` —— `Fernet` | 认证对称加密（按 Fernet 规范为 AES-128-CBC + HMAC-SHA256）；密钥保存在 `key.key` |
| 键盘捕获 | `pynput` | 用户态监听器；按操作系统选择后端 |
| 邮件 | `smtplib`、`email.mime.text` | 标准库；587 端口 SMTP + `starttls()`；占位配置 |
| 调度 | `threading.Timer` | 递归式 60 秒定时器；无异步框架 |
| 文件系统 | `os`、`pathlib` | `ransomware.py` 中的 `os.walk`；`decrypt.py` 中的 `Path.rglob` |
| 文档 | Markdown，3 种语言 | 英语（主要）、葡萄牙语、中文 |
| 版本控制 | Git + GitHub | 无 CI 工作流，无打包元数据 |

### 一览

| 项目 | 值 |
|---|---|
| 两个主要模拟文件夹中的 Python 文件 | **6** —— 4 种行为 + 2 个 `.pyw` 镜像 |
| 虚构测试文件 | **2** |
| 勒索软件密钥文件 | `key.key` —— 本地生成，已被 gitignore |
| 键盘记录器文本输出 | 当前工作目录中的 `log.txt` |
| 邮件发送间隔 | **60 秒**（`Timer(60, ...)`） |
| 源码中的 SMTP 端点 | `smtp.dominio.com:587` + STARTTLS —— 占位符 |
| 文档语言 | **3** |

2026-12-27 在作者本地 `.venv` 中看到的版本为 `cryptography` 51.0.1 和 `pynput` 1.8.2。仓库没有 `requirements.txt` 来固定这些版本。

## 5. 两个模拟如何工作

### 勒索软件路径

1. `ransomware.py` 从自身所在目录启动并显示两个选项。
2. 选项 1 检查 `test_files/` 是否存在，然后加载已有的 `key.key`，或用 `Fernet.generate_key()` 生成新的 Fernet 密钥并写入 `key.key`。
3. `locate_files("test_files")` 递归遍历该目录，跳过名为 `ransomware.py` 或 `key.key` 的文件。
4. 其余每个文件按字节读取，用 `fernet.encrypt(...)` 加密，再写回同一路径。原文件名与扩展名保持不变；内容被替换为 Fernet 令牌。
5. 脚本打印每个路径、总数、密钥位置，以及（若存在）`ransom_note.txt` 的路径。
6. 加密与解密有意分离：`ransomware.py` 没有解密例程。恢复只由 `python3 decrypt.py` 完成，它询问密钥路径，对自己的 `test_files/` 目录使用 `Path.rglob("*")`，忽略符号链接和 `.key` 文件，并把 `InvalidToken` 视为“并非用此密钥加密”而不是崩溃。

仓库中的 `test_files/` 已经处于加密状态。在该目录树上运行选项 1 会把密文再加密一次；要从头开始，请先将两个文件替换为你自己的虚构明文（见第 8 节）。

由于 `ransomware.py` 中的路径是相对路径，该脚本必须从 `ransomware-simulation/` 运行。`decrypt.py` 通过 `__file__` 解析目标目录，并从提示中接受密钥路径（相对路径按当前目录解析）。

### 键盘记录器路径

1. `keylogger.py` 启动 `pynput.keyboard.Listener(on_press=on_press)` 并阻塞在 `listener.join()`。
2. `on_press` 以追加模式打开 `log.txt` 并立即写入按键：可打印字符通过 `key.char`，特殊键写入具名标记。
3. `keylogger.pyw` 是扩展名为 `.pyw` 的同一监听器。在 Windows 上这会改变解释器的启动方式（配合 `pythonw` 时没有控制台窗口）；代码本身不变。
4. `keylogger_email.py` 把捕获的按键保存在全局字符串中。启动时调用 `send_email()`，后者用 `Timer(60, send_email)` 每分钟重新安排一次。如果缓冲区非空，它构造 `MIMEText`，连接 `smtp.dominio.com:587`，用 STARTTLS 升级，登录、发送并退出；尝试之后清空缓冲区并重新安排定时器。
5. `pynput` 的落点取决于操作系统：Windows 上为 Win32 低级键盘钩子（`WH_KEYBOARD_LL`），macOS 上为 Quartz 事件 Tap（`CGEventTapCreate`），Linux 上按后端为 XRecord（X11）或 uinput/evdev。在 macOS 上适用输入监控 / 辅助功能权限。

### 它是什么，不是什么

- **它是教学实验**，不是恶意软件样本：代码精简、结构可读、局限经过刻意设计。
- **它不是真正的勒索软件。** 唯一的勒索信是静态且明确标注的 `ransom_note.txt`；没有支付机制、密钥外泄、持久化、传播、反分析、卷影副本删除或安全擦除。运行时，解密密钥与脚本放在同一个文件夹（已被 gitignore，不会发布）。加密器没有解密选项；恢复位于 `decrypt.py`。它只是可逆的批量加密演示。
- **它不是隐蔽的键盘记录器。** `.pyw` 只在 Windows 上隐藏控制台窗口。没有持久化、混淆、加壳、提权、rootkit 或内核钩子。钩子只是普通 Python 进程内的用户态监听器。
- **默认不会外泄任何内容。** SMTP 主机、地址和密码都是占位符。配置之后，脚本使用带 STARTTLS 的 SMTP —— 相对于 HTTP(S) C2 的替代协议，并非隐蔽信道。
- **实践中并非跨操作系统通用。** 平台行为来自 `pynput` 的后端；本仓库不包含 Windows/macOS 测试矩阵。

## 6. 安全、伦理与法律边界

这是两用知识。只有留在作者控制的机器和数据集内，该实验才是合法的。

- **只在虚拟机或沙箱中运行。** 使用快照、仅主机或仅 NAT 网络，不启用共享文件夹或剪贴板，不接入企业网络，不使用真实账户。
- **保持数据虚构。** 样本文件是虚构的并已标注；绝不要把脚本指向真实文档、凭据或邮箱。
- **不要配置真实收件箱。** 如果改编 `keylogger_email.py`，只使用你控制的、一次性的实验邮箱，绝不要使用个人或企业账户。
- **不要将密钥和捕获的数据提交到 Git。** `key.key` 和 `log.txt` 已被 gitignore，必须留在本地。若 `log.txt` 包含真实文本就删除它，绝不要强制添加。
- **如果意外捕获了真实数据：** 停止进程、删除产物、轮换任何可能泄露的凭据，并遵循你的事件响应流程。

法律上，未经授权的键盘记录可能违反 LGPD（Lei 13.709/2018）和 GDPR；未经授权访问设备也受巴西《刑法》第 154-A 条规范（Lei 12.737/2012，经 Lei 14.155/2021 加重处罚）。完整分析（包括隔离实验与滥用的区分）见 [`DEFENSE_ZH.md`](DEFENSE_ZH.md)。这只是教育性概述，不构成法律建议。

## 7. 项目结构

```
defensive-security-lab/
├── ransomware-simulation/
│   ├── ransomware.py              # 加密器菜单：1 加密、2 退出
│   ├── decrypt.py                 # 独立恢复；提示输入 key.key
│   ├── ransom_note.txt            # 模拟勒索信（静态，无付款要求）
│   └── test_files/
│       ├── confidential_data.txt  # 虚构的个人/财务样本（Fernet 密文）
│       └── passwords.txt          # 虚构的凭据样本（Fernet 密文）
├── keylogger-simulation/
│   ├── keylogger.py               # pynput 监听器 → log.txt
│   ├── keylogger.pyw              # 相同代码，Windows 上无控制台
│   ├── keylogger_email.py         # 内存缓冲区 → 每 60 秒 SMTP
│   └── keylogger_email.pyw        # 相同代码，Windows 上无控制台
├── README.md                      # 英语（主要）
├── README_PT.md                   # 葡萄牙语
├── README_ZH.md                   # 中文
├── DEFENSE.md                     # 技术防御报告（英语）
├── DEFENSE_PT.md                  # 技术防御报告（葡萄牙语）
├── DEFENSE_ZH.md                  # 技术防御报告（中文）
├── LICENSE                        # MIT 许可证 —— 代码和文档
└── .gitignore                     # key.key、log.txt、本地备份和 .venv
```

`key.key` 在运行时生成，不属于受版本管理的目录树。`log.txt` 是 `keylogger.py` 的运行时输出，已被 Git 忽略；应把它视为已捕获的数据，而非源码。

## 8. 快速开始

基于文件的演示不需要构建步骤、服务器或外部服务。以下所有操作都在**隔离虚拟机内部**、拍摄快照之后完成。

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows：.venv\Scripts\activate
pip install cryptography pynput
```

### 运行勒索软件模拟

```bash
cd ransomware-simulation
python3 ransomware.py
# 1 → 加密 test_files/ 并提示 ransom_note.txt
# 2 → 退出
```

解密有意不放在此菜单中；请使用下面的独立 `decrypt.py`。

独立恢复，可在任意目录运行：

```bash
python3 decrypt.py
# 提示：Enter the path to key.key:
```

密钥的相对路径按当前工作目录解析；目标目录始终是 `decrypt.py` 旁边的 `test_files/`。

### 解密仓库中已提交的样本

`ransomware-simulation/test_files/` 下的两个 `.txt` 文件是 Fernet 令牌，而不是可读文本。这是有意为之：仓库保留了已完成加密运行的输出。

- **使用原始本地密钥：** 如果仍保留该次运行生成的 `key.key`（位于同一目录，已被 Git 忽略），请在 `ransomware-simulation/` 下运行：

  ```bash
  python3 decrypt.py
  # Enter the path to key.key: key.key
  ```

  预期输出包括两个文件的 `Decrypted: ...`，以及 `Decryption complete. Decrypted 2 file(s); skipped 0.` 解密会原地把文件恢复为可读的虚构文本。使用不同密钥会触发 `InvalidToken`：脚本打印 `Skipped: ...` 后正常结束，不会崩溃。
- **没有密钥（全新克隆）：** 匹配的密钥有意不予发布，因此仅凭仓库无法解密已提交的密文。要体验完整流程，请把两个文件替换为你自己的虚构明文，运行 `python3 ransomware.py` → 选项 1（会加载已有 `key.key` 或生成新密钥），然后运行 `python3 decrypt.py`。绝不使用真实数据。
- **恢复已发布状态：** 实验后运行 `git restore ransomware-simulation/test_files/` 即可恢复已提交的密文。本地的 `key.key` 仍会被 Git 忽略。

### 全新克隆会看到什么

可用以下只读检查确认已发布状态：

```bash
head -c 21 ransomware-simulation/test_files/confidential_data.txt; echo
head -c 21 ransomware-simulation/test_files/passwords.txt; echo
```

两者都以 Fernet 令牌前缀 `gAAAAA` 开头，不是可读文本。

### 运行键盘记录器模拟

```bash
cd keylogger-simulation
python3 keylogger.py
# 在虚拟机内键入；按键会追加到 ./log.txt
```

邮件变体是模板。只使用你控制的一次性实验邮箱进行配置：

```bash
# 替换 keylogger_email.py 中的占位符之后
python3 keylogger_email.py
```

在 Windows 上，无窗口变体的运行方式为：

```powershell
pythonw keylogger.pyw
pythonw keylogger_email.pyw
```

### 平台说明

- **Linux：** `pynput` 在 X11 上使用 Xorg 后端；uinput 后端需要访问 `/dev/uinput`。无头服务器或纯 Wayland 会话可能无法向其暴露键盘事件。
- **macOS：** 进程需要输入监控 / 辅助功能权限，监听器才能接收到按键。
- **Windows：** `.py` 文件通常会打开控制台；通过 `pythonw` 或双击运行时 `.pyw` 文件不打开控制台。Python 进程对操作系统和 EDR 仍然可见。

## 9. 诚实的局限

- **没有真实支付流程。** `ransom_note.txt` 是静态且明确标注的模拟说明，给出恢复步骤；它不会被脚本写入 `test_files/`，不含付款指示，也不是真实的敲诈。
- **没有自动化测试或 CI。** 没有测试套件、linter 配置、`requirements.txt` 或工作流。第 10 节的检查是手动命令；此处的任何声明都没有失败测试作为支撑。
- **已提交样本是没有公开密钥的密文。** `test_files/` 有意以加密形式保存，以展示一次完整运行；匹配的 `key.key` 留在本地并被 gitignore。全新克隆可以检查密文，但在你提供原始密钥或用虚构明文替换文件重新运行之前无法解密（见第 8 节）。直接对已提交密文运行选项 1 会把它再加密一次。
- **此处未测试跨平台行为。** API 和后端描述来自库和标准操作系统遥测；不包含 Windows、macOS 或 Wayland 测试矩阵。
- **隐蔽性很窄。** `.pyw` 只在 Windows 上抑制控制台窗口；`keylogger_email.py` 把文本留在内存中而不是写入 `log.txt`。没有持久化、混淆、加壳、提权或内核钩子。
- **邮件路径是带失败行为的模板。** 占位符使其默认无法发送。发送尝试之后，即使 SMTP 抛出异常缓冲区也会被清空，所以失败的发送会丢失那批数据；这是示例的局限，不是应复用的模式。
- **T1048.003 映射是近似的。** 代码调用 `starttls()`，它会在传输中加密 SMTP 会话，而 T1048.003 的标题指的是未加密的非 C2 协议。参见 `DEFENSE_ZH.md` 中的映射说明。
- **检测想法是未经测试的假设。** 没有编写、运行或调优任何 EDR 查询、IDS 规则或告警。
- **没有 `/images` 文件夹。** 活动说明中截图是可选项；此处未包含。

## 10. 验证

本仓库尚无自动化检查，因此这些文档中的结构性声明是于 2026-12-27 对照源码手工核验的。可在仓库根目录运行以下命令重新检查：

```bash
# 两个主要模拟文件夹中有 6 个 Python 文件（4 种行为 + 2 个 .pyw 镜像）
find ransomware-simulation keylogger-simulation -maxdepth 1 -type f \
  \( -name '*.py' -o -name '*.pyw' \) | wc -l

# 递归的 60 秒定时器（两处调用点）
grep -c 'Timer(60' keylogger-simulation/keylogger_email.py

# 587 端口 SMTP + STARTTLS
grep -c 'smtplib.SMTP(' keylogger-simulation/keylogger_email.py
grep -c 'starttls()' keylogger-simulation/keylogger_email.py

# key.key 被 Git 排除
grep -c 'key.key' .gitignore

# 已提交的测试文件是 Fernet 令牌（前缀 gAAAAA）
head -c 6 ransomware-simulation/test_files/confidential_data.txt; echo
head -c 6 ransomware-simulation/test_files/passwords.txt; echo

# 模拟勒索信存在
test -f ransomware-simulation/ransom_note.txt && echo NOTE_OK

# 加密器不包含解密例程
if grep -qi 'decrypt' ransomware-simulation/ransomware.py; then echo UNEXPECTED; else echo NO_DECRYPT_OK; fi
```

预期输出：`6`、`2`、`1`、`1`、`1`、`gAAAAA`、`gAAAAA`、`NOTE_OK`、`NO_DECRYPT_OK`。

这些命令确认的是结构，而非运行时行为。行为声明来自阅读代码和在作者本地环境中的运行；未公布端到端或跨平台测试结果。防御报告中的检测说明明确是提议，而非已验证规则。

## 11. 延伸阅读

- [`DEFENSE_ZH.md`](DEFENSE_ZH.md) —— 技术防御报告（MITRE ATT&CK 映射、蓝队对策、LGPD/GDPR 和第 154-A 条）· 另有 [English](DEFENSE.md) 和 [Português](DEFENSE_PT.md)
- [MITRE ATT&CK T1056.001 — Input Capture: Keylogging](https://attack.mitre.org/techniques/T1056/001/)
- [MITRE ATT&CK T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol](https://attack.mitre.org/techniques/T1048/003/)
- [MITRE ATT&CK T1486 — Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)
- [MITRE ATT&CK T1059.006 — Command and Scripting Interpreter: Python](https://attack.mitre.org/techniques/T1059/006/)
- [pynput 文档](https://pynput.readthedocs.io/) · [cryptography — Fernet](https://cryptography.io/en/latest/fernet/)
- [Lei 12.737/2012](https://www.planalto.gov.br/ccivil_03/_ato2011-2014/2012/lei/l12737.htm) · [Lei 14.155/2021](https://www.planalto.gov.br/ccivil_03/_ato2019-2022/2021/lei/l14155.htm) · [LGPD](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm) · [GDPR](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

## 作者

**Brenda Tavares** —— 全栈开发者

- 巴伊亚联邦大学（UFBA）人文科学学士
- Pitágoras Unopar Anhanguera 大学后端开发专业
- GitHub：<https://github.com/Brenda-Tavares>
- LinkedIn：<https://www.linkedin.com/in/brenda-campos-tavares/>

## 许可证

本项目以 [MIT 许可证](LICENSE) 发布。版权所有 (c) 2026 Brenda Tavares。

该许可证允许复用代码和文档；但它不能替代第 6 节的安全使用边界，也不能替代 [`DEFENSE_ZH.md`](DEFENSE_ZH.md) 中的法律分析。
