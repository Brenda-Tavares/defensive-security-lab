# 技术防御报告

> Defensive Security Lab · 针对勒索软件与键盘记录器模拟的 MITRE ATT&CK 映射、蓝队对策与法律风险分析。
>
> [English](DEFENSE.md) · [Português](DEFENSE_PT.md) · **中文**

**维护者：** Brenda Tavares · **最后更新：** 2026-12-27 · **返回：** [README_ZH.md](README_ZH.md)

> **仅在隔离实验环境中使用。** 本报告分析的是为隔离虚拟机/沙箱编写、使用虚构数据且不含真实凭据的脚本。以下检测思路为研究假设，而非生产规则。本报告不构成法律建议。

---

## 1. 背景与教育目的

**目标。** 理解间谍软件/跟踪软件（本仓库以用户态键盘记录器为代表）和勒索软件的机制，用于逆向研究、行为分析和检测签名设计。目的在于从遥测数据中识别行为，而非操作不可检测的工具。

**执行环境。** 仅限于隔离环境（虚拟机/沙箱），不与公司网络、真实数据或生产系统交互。在本仓库中：

- `ransomware-simulation/test_files/` 存放两个虚构样本，以演示运行产生的 Fernet 密文形式保存；其明文带有明确的非生产数据声明，匹配密钥留在本地并被 gitignore。
- `keylogger-simulation/` 把捕获的按键写入本地 `log.txt` 或保留在内存中；邮件字段均为占位符（`smtp.dominio.com`、`your_email@domain.com`、`your_password`）。
- 两个模拟均未实现持久化、提权、传播、C2 或反分析。

**伦理。** 这些知识严格用于防御目的：威胁狩猎、恶意软件分析、检测工程和用户保护。绝不要在你不拥有或未获得明确测试授权的设备、账户或网络上运行这些脚本。如果意外捕获了真实数据，请停止、删除产物、轮换任何已暴露的凭据，并遵循事件响应流程。

### 本实验包含与不包含的内容

| 本仓库包含 | 本仓库不包含 |
|---|---|
| 使用本地 Fernet 密钥的文件加密与解密；静态模拟勒索信（`ransom_note.txt`） | 支付流程、真实敲诈或密钥外泄 |
| 限于 `test_files/` 内的递归文件发现 | 持久化、提权或横向移动 |
| 写入文件或内存的用户态击键捕获 | 内核/驱动级键盘记录器、混淆或加壳 |
| 60 秒定时器 + 带 STARTTLS 的 SMTP 发送（占位符） | HTTP(S) C2、真实邮箱或真实凭据 |
| 三语防御报告 | 已验证的检测规则或跨平台测试矩阵 |

## 2. MITRE ATT&CK 映射

下表将代码中存在的行为映射到 Enterprise ATT&CK 技术。ID 与标题已于 2026-12-27 对照 `attack.mitre.org` 核验。

| ID | 技术 | 代码 / 产物 | 实验中的行为 |
|---|---|---|---|
| T1059.006 | Command and Scripting Interpreter: Python | 所有模拟脚本 | 通过 Python 解释器执行；`.pyw` 是在 Windows 上用无窗口解释器启动的相同代码。 |
| T1056.001 | Input Capture: Keylogging | `keylogger.py`、`keylogger_email.py` | `pynput.keyboard.Listener` 接收按键事件；`on_press` 把字符和特殊键记录到 `log.txt` 或内存缓冲区。 |
| T1048.003 | Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol | `keylogger_email.py` | 非空缓冲区通过 SMTP（`smtp.dominio.com:587`、`starttls()`、`login()`）由递归 60 秒定时器发送。 |
| T1083 | File and Directory Discovery | `ransomware.py`（`os.walk`）、`decrypt.py`（`Path.rglob`） | 递归列出 `test_files/` 下的文件；`ransomware.py` 跳过 `ransomware.py` 和 `key.key`。 |
| T1486 | Data Encrypted for Impact | `ransomware.py`、`test_files/` | 找到的每个文件都用 Fernet 加密并原地覆盖；`key.key` 写入本地。恢复操作逆转该过程。 |

**攻击链。**

- **键盘记录器：** `T1059.006` 执行 → `T1056.001` 输入捕获 → `log.txt` 或内存缓冲区 → `T1048.003` 通过 SMTP 外泄（仅在占位符替换为可用配置之后）。
- **勒索软件：** `T1059.006` 执行 → `test_files/` 内的 `T1083` 发现 → `T1486` 原地加密；恢复用本地密钥逆转加密。

**关于 T1048.003 的映射说明。** 该子技术的标题指的是*未加密*的非 C2 协议。代码在 587 端口调用 `starttls()`，因此在可用配置下，当服务器支持 STARTTLS 时 SMTP 会话在传输中会被加密。该映射遵循活动框架和更广泛的行为：通过替代的非 C2 协议外泄。在需要严格精确时，请同时引用父技术 **T1048（Exfiltration Over Alternative Protocol）** 与 T1048.003，并注意 STARTTLS 会限制网络层的载荷检查。

**此映射不代表什么。** 它不是穷尽的 ATT&CK 画像，也不证明这些脚本在操作上等同于威胁行为者使用的恶意软件。本仓库中没有初始访问、持久化、提权、凭据转储、横向移动或防御规避。

## 3. 攻击向量与对策（蓝队）

每种机制都被视为一个向量：该行为在遥测中是什么样子，以及哪些控制可以阻断它。

### 3.1 捕获向量 —— 用户态键盘钩子

**向量。** `keylogger.py` 和 `keylogger_email.py` 调用 `pynput.keyboard.Listener`。仓库并不直接调用操作系统 API；由 `pynput` 选择后端：

- **Windows：** 低级键盘钩子（`WH_KEYBOARD_LL`，通过 `SetWindowsHookEx` 安装）。
- **macOS：** Quartz 事件 Tap（`CGEventTapCreate`）。
- **Linux：** 通过 Xorg 后端使用 X11 的 XRecord，或使用 `/dev/uinput` 的 uinput/evdev 后端。

监听器位于普通 Python 进程的用户态，在按键到达焦点应用程序之前截获按键。没有内核驱动、rootkit 或提权。

**检测。**

- EDR 遥测：未签名或解释型进程安装或使用钩子的行为：Windows 上的 `SetWindowsHookEx` / `WH_KEYBOARD_LL`；macOS 上的 `CGEventTapCreate` 加辅助功能/输入监控授权；Linux 上的 XRecord 客户端或 `/dev/uinput` 访问。
- 进程异常：`python`/`pythonw` 长时间运行且无控制台或父 shell、从用户可写路径启动，或由文档阅读器、安装程序、压缩工具派生。
- 文件遥测（针对 `keylogger.py`）：以人类打字节奏向同一 `log.txt` 反复进行小量追加。
- 仅内存变体：`keylogger_email.py` 不触碰 `log.txt`，因此没有端点文件信号；检测依赖进程、钩子和网络遥测。

**对策。** 具行为规则的 EDR/杀毒软件；应用程序白名单和受控的 Python 环境；最小权限；限制 Linux 上对 `/dev/uinput` 的访问；审查 macOS 辅助功能/输入监控授权；监控可疑进程血缘；钓鱼与虚假扩展程序的用户意识。MFA 和密码管理器可降低被捕获并复用的密码的价值，但无法阻止按键被捕获。

### 3.2 外泄向量 —— 587 端口直接 SMTP

**向量。** `keylogger_email.py` 通过 `smtplib.SMTP("smtp.dominio.com", 587)` 把内存缓冲区作为 `MIMEText` 消息发送，调用 `starttls()`，用 `login()` 认证，并通过 `threading.Timer` 每 60 秒重新安排自己。直接 SMTP 是 HTTP(S) 命令与控制的替代方式，常绕过仅检查 Web 流量的代理。在本仓库中主机、地址和密码都是占位符；在有人配置之前不会有任何内容离开机器。

**检测。**

- 网络流 / IDS / IPS / NGFW 遥测：来自通常不发送邮件的网段或主机的出站 SMTP（587、25 或 465）；连接到批准中继列表之外的 SMTP 主机；约 60 秒周期的连接；小量重复传输；对意外邮件主机的 DNS 查询。
- 端点：EDR 网络事件把 SMTP 连接归因于 Python 进程而非批准的邮件客户端；Python 进程同时具有键盘钩子活动和出站 587 端口连接。
- 目标邮件服务器日志：来自意外 IP 的认证尝试。
- 由于 STARTTLS 加密会话，网络检查通常只能看到连接元数据和密文，而非捕获的文本。主机遥测和邮件服务器日志是更强的来源。

与此向量一致的 MITRE ATT&CK 缓解措施包括 **M1037（Filter Network Traffic）**、**M1030（Network Segmentation）**、**M1031（Network Intrusion Prevention）** 和 **M1057（Data Loss Prevention）**。

**对策。** 默认拒绝出站；仅允许批准的邮件中继发送 SMTP；阻止工作站直接 SMTP；强制邮件经网关认证；记录 DNS 与流量；在适用处使用 DLP；对非邮件主机的周期性出站 SMTP 告警。

### 3.3 隐藏向量 —— 后台定时器与 `.pyw`

**向量。** `threading.Timer` 在后台线程中维持邮件周期。`keylogger.pyw` 和 `keylogger_email.pyw` 是扩展名为 `.pyw` 的副本，在 Windows 上用 `pythonw` 启动或双击运行时会抑制控制台窗口。`keylogger_email.py` 仅把捕获文本保留在内存中。

**本仓库没有持久化机制**：没有注册表 Run 键、启动文件夹项、计划任务、cron 任务、systemd 单元、LaunchAgent/LaunchDaemon 或服务。此处的向量是进程运行期间的隐藏，而非持久化。

**检测。** 搜寻无窗口或孤立的 Python 进程、长时间运行且无控制台或父 shell 的 `pythonw.exe`/`python`、从临时目录或下载目录启动的脚本，以及同时监听键盘输入并打开出站 SMTP 连接的进程。对于真实持久化，相关来源将是任务计划程序（Task Scheduler）操作日志、cron/systemd 变更、Run 键变更和 LaunchAgent/LaunchDaemon 创建；本仓库未实现这些机制。

**对策。** EDR 进程树可见性；白名单；把交互式解释器使用限制在批准环境中；监控并限制新的自启动项；主机防火墙与出站策略。

### 3.4 勒索软件向量 —— 递归发现与原地加密

**向量。** `ransomware.py` 用 `os.walk` 枚举 `test_files/` 下的文件，读取每个文件，用 Fernet 加密字节并覆盖同一路径。它在工作目录写入 `key.key`。它不重命名文件、不追加扩展名、不删除备份，也不向目标文件夹投放勒索信；`ransom_note.txt` 是单独引用的静态产物。

**检测。**

- FIM / 诱饵文件和熵监控：短时间内对一批文件的密集写入，内容变为高熵，而文件名和扩展名保持不变。
- 端点进程行为：Python 进程读取并写入大量用户文件、在目标目录附近创建小型密钥类文件、且不在正常开发流程中运行。
- 真实勒索软件还会增加此处不存在的行为指标（删除卷影副本、停止服务、修改扩展名、投放到目标目录的勒索信）；它们属于更广泛的检测集合。

**对策。** 带恢复测试的离线/不可变备份（3-2-1）；最小权限 —— 不要以 root/管理员运行实验；EDR/杀毒软件；应用程序白名单；打补丁；网络分段；针对钓鱼和盗版软件的用户意识；备份与管理控制台的 MFA。就本实验而言：加密前为虚拟机拍摄快照，恢复便轻而易举。

### 3.5 映射到活动反思维度的纵深防御

| 维度 | 对这些模拟的作用 | 实践控制 |
|---|---|---|
| 杀毒 / EDR | 标记钩子使用、解释型进程的大规模文件写入和 Python→SMTP 连接；阻止已知工具 | 更新特征与行为引擎；审查告警；实验虚拟机上也保持 EDR |
| 防火墙 / 网络 | 阻断直接 SMTP 外泄并限制 C2；实现网络分段 | 默认拒绝出站；仅允许批准邮件中继；IDS/IPS；DNS 与流量日志；仅主机或仅 NAT 实验网络 |
| 沙箱 | 遏制执行并使练习可逆 | 一次性虚拟机、快照、无共享文件夹或剪贴板、隔离用户、虚构数据、无真实邮箱 |
| 用户意识 | 降低初始投递（钓鱼、盗版软件、虚假扩展）和凭据复用 | 培训；MFA；密码管理器；报告渠道；避免未知软件 |
| 备份与最小权限 | 真实勒索软件攻击后恢复可用性；限制影响范围 | 3-2-1 备份；恢复测试；标准用户；打补丁 |

### 3.6 从代码到遥测：检测假设

该表是检测工程的起点，不是已交付的规则列表。本仓库未测试任何这些分析。

| 产物 | 遥测 | 待验证的检测假设 |
|---|---|---|
| `keylogger.py` | 进程创建、钩子 API 使用、`log.txt` 写入 | 来自意外路径的 Python 进程安装低级键盘钩子或使用 XRecord/uinput，并向本地日志追加 |
| `keylogger.pyw` | 进程创建（`pythonw` / 双击）、无控制台窗口 | 无窗口 Python 进程具有键盘钩子活动且没有父 shell 或已签名应用上下文 |
| `keylogger_email.py` | 钩子使用、来自该 PID 的出站 TCP 587 连接、周期规律 | 非邮件 Python 进程周期性发起出站 SMTP 连接，尤其是连接未批准主机 |
| `ransomware.py` | 同一目录树内大量文件写入、熵变化、创建 `key.key` | 单个进程在短窗口内重写一批文件并保留名称/扩展名，同时留下小型本地密钥文件 |
| `decrypt.py` | 读取用户提供的密钥并批量解密文件 | 通常为良性恢复；意外的批量解密也可能是其他工具的破坏步骤 |

**签名思路。** 检测签名应组合行为，而不仅是字符串：单独的 Python 解释器很正常；同时注册键盘钩子、以打字节奏追加文件并发起 SMTP 出站的 Python 进程则不正常。常用遥测来源包括 Sysmon/EDR 进程树、API 调用遥测、FIM、Zeek/NetFlow 记录和邮件服务器日志。

## 4. 风险分析与法律合规

这些脚本具有两用性。风险不在于使用 Fernet 或 `pynput`，而在于对属于他人的设备或数据运行它们，或无合法依据地收集数据。

### 4.1 数据保护 —— LGPD 与 GDPR

键盘记录器可能捕获凭据、会话令牌、私人消息和财务数据，其时间数据根据语境也可能被作为行为生物识别处理。根据 **LGPD（Lei 13.709/2018）**，属于个人数据（第 5 条第 I 款）；与自然人关联的生物识别数据可能属于敏感个人数据（第 5 条第 II 款）。根据 **GDPR**，属于个人数据（第 4 条第 1 款），用于唯一识别自然人的生物识别数据属于特殊类别（第 9 条）。

| 要求 | LGPD | GDPR |
|---|---|---|
| 合法依据 | 第 7 条；敏感数据需同意，第 11 条 | 第 6 条；特殊类别，第 9 条 |
| 目的限制 / 最小化 / 透明 | 第 6 条 | 第 5 条第 1 款 |
| 安全 | 第 46 条 | 第 32 条 |
| 事件通报 | 第 48 条 | 第 33–34 条 |
| 影响评估 | 第 38 条（RIPD） | 第 35 条（DPIA） |

没有合法依据和透明度，记录用户按键就是非法的。虚构样本文件的存在正是为了让实验永不处理真实个人数据。SMTP 占位符和没有任何真实邮箱使实验远离外泄场景。勒索软件增加对可用性和完整性的损害，面对真实数据时还可能触发数据泄露通报义务。

### 4.2 巴西刑法 —— 《刑法》第 154-A 条

第 154-A 条规定，未经装置使用者明确或默示授权，侵入他人计算机装置（无论是否联网），以获取、篡改或销毁数据或信息，或安装漏洞以获取非法利益，即构成犯罪。刑罚为 **1 至 4 年监禁并处罚金**（条文由 Lei 14.155/2021 修订；罪名由 Lei 12.737/2012 引入），若入侵造成经济损失则加重三分之一至三分之二（第 2 款）。根据行为性质，还可能适用其他条款 —— 例如诈骗、毁损或敲诈。

**本项目的边界。** 在隔离环境中针对作者自己的虚拟机、处理 `test_files/` 中的虚构文件运行这些脚本属于学习练习。未经明确授权，将相同代码用于他人的设备、账户、邮箱或数据集，可能构成未经授权访问及相关犯罪，并产生民事责任和 LGPD 处罚。学术目的不是未经授权使用的抗辩理由。

### 4.3 安全实验检查清单

- [ ] 一次性虚拟机或沙箱，执行前拍摄快照。
- [ ] 仅主机或仅 NAT 网络；不接入企业网络、共享文件夹或剪贴板。
- [ ] 仅使用虚构数据；不含真实凭据、邮箱或个人文件。
- [ ] SMTP 字段保持为占位符，或只替换为你控制的一次性实验邮箱。
- [ ] `key.key` 和任何捕获的 `log.txt` 排除在 Git 与公开分享之外。
- [ ] 不对第三方系统执行。
- [ ] 如果捕获了真实数据：停止、删除、轮换凭据，遵循事件响应与适用的通报规则。

本清单仅供教育，不能替代针对具体情境的法律或安全审查。

## 5. 本报告不声称的内容

- **未测试任何检测。** 第 3 节的假设来自阅读代码和所引用的 ATT&CK 条目；此处没有执行或调优任何 EDR 查询、IDS 规则或告警。
- **无跨平台验证。** API 名称描述的是 `pynput` 后端和标准遥测来源；仓库不包含 Windows、macOS 或 Linux 的测试结果。
- **映射并非穷尽。** 它只覆盖本代码中的行为；不是真实世界中勒索软件或键盘记录器的完整画像。
- **T1048.003 映射是近似的。** STARTTLS 加密传输，而该子技术标题指的是未加密协议。需要精确时请同时引用 T1048。
- **代码被刻意限制。** 本仓库不存在持久化、提权、C2、支付流程、混淆或内核钩子。
- **已发布样本是没有公开密钥的密文。** 全新克隆可以检查加密后的 `test_files/`，但解密需要原始本地 `key.key`；没有它时，请从虚构明文重新开始。
- **这不是法律建议。** 数据保护和刑事规则取决于司法管辖区与事实；真实案件请咨询合格法律专业人士。

## 6. 参考资料

- [MITRE ATT&CK T1056.001 — Input Capture: Keylogging](https://attack.mitre.org/techniques/T1056/001/)
- [MITRE ATT&CK T1048 — Exfiltration Over Alternative Protocol](https://attack.mitre.org/techniques/T1048/)
- [MITRE ATT&CK T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol](https://attack.mitre.org/techniques/T1048/003/)
- [MITRE ATT&CK T1486 — Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)
- [MITRE ATT&CK T1083 — File and Directory Discovery](https://attack.mitre.org/techniques/T1083/)
- [MITRE ATT&CK T1059.006 — Command and Scripting Interpreter: Python](https://attack.mitre.org/techniques/T1059/006/)
- ATT&CK 缓解措施：[M1037 Filter Network Traffic](https://attack.mitre.org/mitigations/M1037/)、[M1030 Network Segmentation](https://attack.mitre.org/mitigations/M1030/)、[M1031 Network Intrusion Prevention](https://attack.mitre.org/mitigations/M1031/)、[M1057 Data Loss Prevention](https://attack.mitre.org/mitigations/M1057/)
- [pynput 文档](https://pynput.readthedocs.io/)
- [cryptography — Fernet](https://cryptography.io/en/latest/fernet/)
- [Lei 12.737/2012（Planalto）](https://www.planalto.gov.br/ccivil_03/_ato2011-2014/2012/lei/l12737.htm)
- [Lei 14.155/2021（Planalto）](https://www.planalto.gov.br/ccivil_03/_ato2019-2022/2021/lei/l14155.htm)
- [LGPD — Lei 13.709/2018（Planalto）](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm)
- [GDPR — Regulation (EU) 2016/679（EUR-Lex）](https://eur-lex.europa.eu/eli/reg/2016/679/oj)
