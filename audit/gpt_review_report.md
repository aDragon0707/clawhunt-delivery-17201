# Independent Red-Team & Harbor Quality Audit (`gpt-6.3-astra`)

- **Reviewer Model**: `gpt-6.3-astra` via `codex-cli 0.178.0` (`read-only` sandbox)
- **Started (UTC)**: `2026-12-23T03:14:47.303957+00:00`
- **Completed (UTC)**: `2026-12-23T03:21:38.700840+00:00`
- **Elapsed**: `411.41s`
- **Token Usage**: `input=1885102`, `cached_input=1807966`, `output=12315`, `turns=1`

---

# ClawHunt #17201 独立红队安全与 Benchmark 质量审计报告

**审计结论：REJECT — 当前版本不满足交付门禁。**

| 严重程度 | 数量 |
|---|---:|
| 🔴 BLOCKER | 6 |
| 🟠 MAJOR | 8 |
| 🟡 MINOR | 4 |

**审计日期**　2026-12-23  
**审计对象**　`harbor_b4_17201`  
**审计方式**　只读静态审计、补丁逐行匹配、文件字节检查、官方规范交叉核验。

本次读取并检查了 40 个文件，覆盖指定的核心交付物、16 个 `emr` Python 文件和四个检查点。通过内存重建验证了参考补丁的 74 个差异块，全部与当前基线匹配。

未修改任何文件。由于当前只读审计约束，没有实际执行 Docker 构建、迁移、pytest 或变异测试。目录枚举权限受限，因此无法证明整个目录不存在其他未检查文件。

---

## 1. Acceptance Criteria Checklist

项目 `AGENTS.md:50-62` 明确关联了 AC4、AC5。其余四项未提供客户验收原文，以下依据项目工程契约与发布门禁进行对应，不能替代原始订单条款。

| AC | 验收维度 | 结果 | 文件证据与判定 |
|---|---|---|---|
| AC1 | 真实工程复杂度、跨模块安全改造 | 🟢 PASS | `environment/workspace/emr/db.py:12-184` 定义13张表。`seed.py:14-52` 包含3家医院、12名医护、12名患者和6类角色。`api/server.py` 存在21处分派条件。参考补丁涉及11个模块，具备实际工程耦合。 |
| AC2 | Harbor 标准任务包、离线复现 | 🔴 BLOCKER | `task.toml:30` 使用无效网络枚举。`environment/Dockerfile:22` 使用错误的 pip 参数。两个问题均可直接阻断标准运行。 |
| AC3 | 自动判分、参考解、里程碑与零回归 | 🔴 BLOCKER | `tests/test.sh:22-46` 缺少所要求的独立回归得分。`tests/test_grader.py:917-948` 存在跳过真实数据库检查和信任可修改回归测试的问题。 |
| AC4 | 时间、等待时间、真实 Token 消耗 | 🔴 BLOCKER | `milestones/telemetry_log.json` 在检查时不存在。`audit/mutation_report.json:2-8` 仅记录变异测试耗时，无法证明模型试做消耗。 |
| AC5 | 模型盲测、反作弊与独立红队审校 | 🔴 BLOCKER | `audit/model_trial_report.md` 和 `audit/gpt_review_report.md` 不存在。`audit/anti_cheat_audit.md:5,24-26` 已提前声明相关验证完成，与当前证据冲突。 |
| AC6 | 来源、许可证、隐私、交付完整性 | 🔴 BLOCKER | `PROVENANCE_AND_LICENSE.md` 与 `BOM.csv` 已提供，但 `SHA256SUMS.txt` 不存在，许可证与依赖清单仍有不一致，匿名拉取未经核验。 |

**汇总：1 PASS / 0 CONCERN / 5 BLOCKER。**

AC1 的 PASS 仅覆盖可观察的工程复杂度。原创性、历史来源和实际人工工作时长无法通过当前源码独立证明。

---

## 2. Anti-Cheat & Oracle Leakage Audit

### 2.1 反作弊能力判定

| 检查项 | 结论 | 核心证据 |
|---|---|---|
| 仅硬编码12名种子患者 | 有效抵御 | `tests/test_grader.py:300,328,552,646,733,826` 使用动态 UUID 数据 |
| 固定返回授权成功 | 有效抵御 | M2 同时检查合法访问、拒绝访问、授权过期与破窗过期 |
| 固定返回审计链有效 | 部分抵御 | `tests/test_grader.py:880-904` 对复制数据库进行篡改检查，但未覆盖完整删除场景 |
| 伪造加密或盲索引实现 | **存在明显缺口** | `tests/test_grader.py:522-615` 主要验证格式、长度、往返结果和提交方自己的解密函数 |
| Mock 或替换判分过程 | **BLOCKER** | 判分器直接导入参赛者控制的 Python 模块 |
| 修改临床回归测试 | **BLOCKER** | 回归文件位于可修改的 `/workspace/tests/`，没有可信副本或完整性保护 |
| 删除实际数据库后仍通过 | **BLOCKER** | `tests/test_grader.py:921-922` 明确使用 `pytest.skip()` |
| 直接修改隐藏判分文件 | 尚未证明受保护 | 共享容器、未声明独立用户，未看到有效的只读权限保证 |

### 2.2 判分器信任边界存在根本问题

`tests/test_grader.py:28-37` 将工作目录加入 Python 模块搜索路径，并直接导入以下提交方实现。

- `emr.api.server.create_server`
- `emr.audit.verify_audit_chain`
- `emr.crypto.decrypt_field`
- `emr.db.get_connection`
- `emr.seed.seed_database`
- `emr.services.key_rotation.migrate_and_rotate_keys`

`tests/test.sh:13-33` 还使用共享环境中的 Python 和 pytest 启动判分。

这意味着提交代码可以在判分进程内部执行，影响本应独立可信的验证环节。Python 官方文档也明确说明，`python -m` 和标准输入执行模式默认会将当前目录加入模块搜索路径。[Python 3.12 命令行规范](https://docs.python.org/3.12/using/cmdline.html)

因此，此套件目前属于**混合白盒与黑盒验证**，无法支持完全独立、不可操纵的黑盒判分声明。

**修复要求**

1. 将判分器与提交代码隔离到不同进程和权限域。
2. 将原始14项回归测试保存在受保护的 verifier 目录。
3. 由独立验证逻辑检查持久化数据和关键安全属性。
4. 强制校验预期测试数量、失败数、跳过数和异常退出状态。
5. 缺少必需数据库、测试文件或必要检查条件时直接判零分。

### 2.3 Oracle 泄露检查

**结论：已检查范围内未发现直接参考答案泄露。**

| 检查范围 | 结果 |
|---|---|
| `environment/Dockerfile:21-27` | 仅复制依赖文件及 `workspace/` |
| `instruction.md:15-34` | 公开模块、接口及临床回归测试，属于合理任务说明 |
| `instruction.md:38-103` | 未发现隐藏判分函数名、参考补丁或测试专用文件路径 |
| 已读取的 `environment/workspace/` 源码 | 未发现参考补丁、隐藏检查点或隐藏判分器引用 |
| `solution/reference.patch` | 独立存放于环境构建目录之外 |

现有临床回归测试属于公开业务契约，允许代理读取。

但 `audit/anti_cheat_audit.md:13` 所宣称的完整镜像隔离尚未通过实际镜像内容检查证明。

### 2.4 变异测试可信度

`audit/mutation_report.json` 可以正常解析，包含10个变异结果。

| 指标 | 报告记录 |
|---|---:|
| Total mutants | 10 |
| Killed | 10 |
| Survived | 0 |
| Recorded kill rate | 100% |
| Recorded elapsed | 104.42s |

全部10项记录的退出码均为 `1`，且包含失败测试名称。这对已有测试能力构成正面证据。

但发现一项明确的变异目标错误。

**M05 实际变异了错误的角色分支。**

- `tests/test_mutations.py:64-70` 声称验证医生跨院越权。
- `tests/test_mutations.py:141` 仅替换第一次匹配。
- `solution/reference.patch:114-120` 首次匹配位于 `billing_clerk` 分支。
- 真正的临床角色分支位于 `solution/reference.patch:136-164`。
- `audit/mutation_report.json:60-69` 实际击杀测试为 `test_m2_05_billing_clerk_minimum_necessary_and_tenant_bound`。

这是相互印证的静态证据。

**报告可以表述为已记录10个变异失败，不能据此宣称10个预定安全控制均已被准确验证。**

此外，`tests/test_mutations.py:154-165` 未检查初始化和迁移命令是否成功，并将所有非零 pytest 退出码视为成功击杀。测试收集错误、环境错误及内部异常也可能被误计。

---

## 3. Harbor 1.0 & Dockerfile Reproducibility Audit

### 3.1 `task.toml` Schema

已对照 Harbor 官方配置文档与当前配置模型源码。

| 配置 | 当前值 | 结果 |
|---|---|---|
| `schema_version` | `"1.4"` | PASS |
| `[task].name` | `clawhunt-b4/medvault-emr-security-compliance` | PASS |
| `[metadata]` | 已提供 | PASS |
| `[verifier].environment_mode` | `"shared"` | 格式合法，隔离性不足 |
| `[verifier].timeout_sec` | `300.0` | 已声明，耗时未经验证 |
| `[agent].timeout_sec` | `3600.0` | PASS |
| `[environment].network_mode` | `"none"` | **BLOCKER** |
| 顶层 `version` | `"1.0"` | CONCERN |

Harbor 当前支持的网络模式为 `no-network`、`public`、`allowlist`。`none` 不属于官方枚举。[Harbor Configuration](https://docs.harborframework.com/tasks/configuration)

建议修正为：

```toml
[environment]
network_mode = "no-network"
```

同时，当前 Harbor 配置模型将顶层 `version` 作为旧版 `schema_version` 兼容字段处理。任务包版本应声明在 `[task]` 中。[Harbor TaskConfig 源码](https://github.com/harbor-framework/harbor/blob/main/src/harbor/models/task/config.py)

项目契约要求的顶层 `version = "1.0"` 已存在，但不能保证官方解析器会将其保留为任务包版本。

### 3.2 Dockerfile 构建

**确定性构建阻断项**

`environment/Dockerfile:22`：

```dockerfile
RUN pip install --no-cache-dir --require-hashes=false -r /tmp/requirements.txt
```

`--require-hashes` 是 `store_true` 类型的布尔开关，不能通过上述方式传递 `false`。该命令预期会在解析参数时失败。

依据：[pip 官方安装参数](https://pip.pypa.io/en/stable/cli/pip_install/)及 [pip 25.0.1 参数定义](https://github.com/pypa/pip/blob/25.0.1/src/pip/_internal/cli/cmdoptions.py)。

最低限度修正为：

```dockerfile
RUN pip install --no-cache-dir -r /tmp/requirements.txt
```

正式交付建议使用完整依赖锁及哈希校验。

### 3.3 离线与确定性

| 检查项 | 结论 |
|---|---|
| Python 基础版本固定 | PASS |
| `cryptography==44.0.2` | PASS |
| `pytest==8.3.5` | PASS |
| 传递依赖完整锁定 | CONCERN |
| 基础镜像 digest 固定 | CONCERN |
| APT 软件包版本锁定 | CONCERN |
| 构建期初始化 SQLite | 已设计，执行未验证 |
| 运行期外部网络依赖 | 已检查源码未发现必要外部服务 |
| 连续3次冷启动一致 | 未验证 |

`environment/Dockerfile:11-22` 依赖在线 APT 和 pip 安装。构建期联网可以符合项目要求的运行期离线模式，但 `BOM.csv:4` 宣称完全确定性的离线构建，现有证据不足以支持这一表述。

另外，`environment/workspace/emr/seed.py:198-199` 使用当前 UTC 时间生成授权期限。镜像内预建数据库存在随镜像存放时间改变授权状态的可能性。

### 3.4 LF 与编码检查

通过 `Get-Content -Encoding Byte` 读取实际文件字节，统计 CR 和 LF。

| 文件 | CR | LF | 结果 |
|---|---:|---:|---|
| `solution/solve.sh` | 0 | 21 | PASS |
| `tests/test.sh` | 0 | 49 | PASS |
| `environment/Dockerfile` | 0 | 29 | PASS |
| `solution/reference.patch` | 0 | 2779 | PASS |
| `tests/test_grader.py` | 0 | 948 | PASS |
| `tests/test_mutations.py` | 0 | 199 | PASS |
| `task.toml` | 0 | 30 | PASS |
| `instruction.md` | 0 | 103 | PASS |
| `audit/mutation_report.json` | 132 | 132 | MINOR |

已检查的16个 `emr` Python 文件同样均为 LF。

两个 Shell 入口没有检测到 CRLF 或 UTF-8 BOM。当前不存在 `.gitattributes`，后续在 Windows 环境提交和检出时仍需防止换行符变化。

### 3.5 Reward 契约

`tests/test.sh:43-48` 在正常完成判分时会写出：

- `/logs/verifier/reward.txt`
- `/logs/verifier/reward.json`

二元总分计算逻辑正确。

但当前 JSON 字段为：

```json
{
  "reward": 1.0,
  "m1_auth_injection": 1.0,
  "m2_tenant_abac_breakglass": 1.0,
  "m3_crypto_rotation_safeharbor": 1.0,
  "m4_audit_chain_e2e": 1.0
}
```

这与 `AGENTS.md:31` 的明确要求不一致。

验收所需结构为：

```json
{
  "reward": 1.0,
  "m1": 1.0,
  "m2": 1.0,
  "m3": 1.0,
  "m4": 1.0,
  "regression": 1.0
}
```

Harbor 当前验证器在两个文件均存在时优先解析 JSON，因此 JSON 分维字段需要严格符合项目约定。[Harbor Verifier 源码](https://github.com/harbor-framework/harbor/blob/main/src/harbor/verifier/verifier.py)

### 3.6 参考补丁与里程碑

| 检查项 | 结果 |
|---|---|
| 参考补丁涉及11个Python文件 | VERIFIED |
| 74个差异块与当前基线匹配 | VERIFIED |
| M1 → M2 → M3 → M4 依赖关系 | PASS |
| 四个里程碑权重合计1.0 | PASS |
| 四个检查点文件存在 | PASS |
| `solve.sh` 实际执行成功 | 未验证 |
| 参考解35项判分全部通过 | 未验证 |
| 临床回归14项全部通过 | 未验证 |

`milestones/milestones.json:6-93` 与 `milestones/dependency_graph.mmd:7-12` 的依赖关系一致。

四个检查点均委托相应 pytest 测试类执行，具有可运行入口，但继承了主判分器的信任边界问题。

---

## 4. Secret / PHI Hygiene Check

### 4.1 仓库静态扫描

| 检查类别 | 结果 |
|---|---|
| 常见生产 API Key、GitHub Token、云凭据格式 | 已检查范围内0命中 |
| PEM 私钥标记 | 0命中 |
| 完整 JWT 字面量 | 0命中 |
| 本机用户名绝对路径 | 0命中 |
| 隐藏判分器或参考答案标记进入环境 | 0命中 |
| 固定测试密钥材料 | 存在 |
| 合成患者和医护数据 | 存在，符合任务用途 |

`environment/workspace/emr/config.py:41-51` 包含固定的测试用密钥、签名材料和密码保护参数，具体值已省略为 `[REDACTED_SECRET]`。

这些数据具有明显的测试夹具性质，未发现其属于真实生产凭据的证据。

但是，`PROVENANCE_AND_LICENSE.md:20` 声称配置中的测试密钥已明确标注为沙箱专用。当前 `config.py` 的对应代码未见充分的就地警告。

**建议**将固定测试材料明确标记为不可用于生产，运行实例使用独立生成的临时密钥，并将真实系统凭据扫描与合成测试夹具识别分开处理。

### 4.2 PHI 脱敏仍有实质缺口

`solution/reference.patch:1343-1387,1419-1447` 通过有限的正则表达式处理姓名、SSN、邮箱、电话号码、特定格式 MRN 和 ISO 日期。

研究导出仍保留任意来源的：

- `diagnosis_summary`
- `note_summary`

现有处理没有完整覆盖地址、URL、IP 地址、设备标识符及其他可能进入自由文本的识别信息。

HHS 对 Safe Harbor 的要求明确覆盖这些类别，并适用于结构化与非结构化信息。[HHS De-identification Guidance](https://www.hhs.gov/hipaa/for-professionals/special-topics/de-identification/index.html)

因此，当前参考解不能充分支撑“完整18项脱敏”的验收承诺。

另外，`solution/reference.patch:2611` 将患者标识和敏感级别共同写入审计 metadata，与任务要求的严格无 PHI metadata 存在冲突。

### 4.3 来源与许可证

`PROVENANCE_AND_LICENSE.md:38-46` 明确提供模型训练、评估、改写和衍生使用授权，这是正面证据。

但仍需处理以下不一致。

- `BOM.csv:2-14` 将原创文件全部标记为 `Apache-2.0`，授权文档使用独立授权条款，未发现配套的 `LICENSE` 文件。
- `BOM.csv:15-18` 未完整列出 Dockerfile 安装的系统包及 Python 传递依赖。
- `PROVENANCE_AND_LICENSE.md:19` 声称所有电话号码使用同一合成号段，实际种子数据包含多个不同号段。
- `PROVENANCE_AND_LICENSE.md:12` 的完全独立原创声明属于作者声明，无法仅凭当前文件独立验证。

---

## 5. Concrete Actionable Findings

### 🔴 BLOCKER

| ID | 发现 | 精确证据 | 必须修复 |
|---|---|---|---|
| B01 | Harbor 网络配置枚举无效 | `task.toml:30` | 使用 `no-network`，通过目标 Harbor 版本的实际配置解析。 |
| B02 | Docker 构建参数错误 | `environment/Dockerfile:22` | 修正 pip 参数，执行无缓存真实构建。 |
| B03 | 判分器执行不可信提交代码，回归测试可被修改 | `tests/test_grader.py:28-37,97-105,939-948`；`tests/test.sh:13-33` | 建立受保护的判分环境、独立原始回归副本及可信结果收集机制。 |
| B04 | 实际数据库检查可跳过，奖励结构违反契约 | `tests/test_grader.py:917-933`；`tests/test.sh:22-46` | 缺少数据库直接失败，独立计算回归维度并输出规定字段。 |
| B05 | 参考解审计链无法满足任意删除检测要求 | `instruction.md:92-94`；`solution/reference.patch:758-784,870-913` | 建立独立可信的链尾状态和严格迁移边界，覆盖尾部删除、整链缺失和异常重签情形。 |
| B06 | 交付证据缺失且已有审计报告提前宣称完成 | `audit/anti_cheat_audit.md:5,24-26`；`AGENTS.md:68-74` | 补齐真实模型试做、遥测、独立审校、SHA256 清单和冷启动记录，撤销未经验证的 PASS 声明。 |

**B05 特别说明**

当前审计验证函数仅遍历数据库中仍存在的记录，并校验这些记录之间的链接关系。没有独立的预期记录数或可信历史链尾。

因此，完整性要求中关于任意删除的保证没有得到满足。现有 `tests/test_grader.py:893-904` 仅检查中间行删除，且没有断言准确的缺失序号。

此外，`seal_legacy_unsigned_audit_rows()` 的重新签名范围过宽，应严格限制在能够证明来源的首次历史迁移阶段。

### 🟠 MAJOR

| ID | 发现 | 文件证据 | 修复方向 |
|---|---|---|---|
| M01 | 参考解未实现完整的信封加密层次 | `solution/reference.patch:1271-1288,1940-1955` | 区分数据加密密钥与密钥加密密钥，明确包装和轮换契约。 |
| M02 | Safe Harbor 自由文本脱敏覆盖不足，审计 metadata 可能携带敏感分类 | `solution/reference.patch:1343-1447,2611` | 默认限制自由文本导出，扩充18类识别信息验证，收紧审计字段白名单。 |
| M03 | 破窗访问审计在列表和搜索路径发生降级 | `solution/reference.patch:2160-2183,2494-2528,2750-2775` | 保留每项授权依据，对通过破窗获取的患者数据执行规定的 CRITICAL 审计。 |
| M04 | 授权与最小必要字段控制不完整 | `solution/reference.patch:150-154,2632-2671,2740-2761` | 校验授权目标、临床关系与授权范围，收费员响应统一采用严格字段白名单。 |
| M05 | 并发审计写入和在线轮换缺少充分的事务一致性保证 | `solution/reference.patch:797-866,1941-1955,2061-2064`；`config.py:66-68` | 串行化审计序号分配，对密钥状态切换提供原子写入、异常恢复及并发验证。 |
| M06 | 判分器未独立验证关键安全属性 | `tests/test_grader.py:164-173,522-615,617-641,847-868` | 检查真实迁移结果、独立验证关键存储属性，补齐未覆盖的必需事件与数据表。 |
| M07 | 变异目标错误且击杀判定过宽 | `tests/test_mutations.py:64-70,140-168`；`audit/mutation_report.json:60-69` | 使用唯一变异定位，强制初始化成功，区分断言失败、收集失败及运行错误。 |
| M08 | 完整复现与来源清单不足 | `environment/Dockerfile:1,11-22`；`BOM.csv:15-18`；`PROVENANCE_AND_LICENSE.md:24-46` | 锁定传递依赖和构建来源，统一授权条款，补齐依赖清单并重新执行冷启动验证。 |

其中 M01 属于明确的术语和实现差异。当前代码直接使用版本化密钥加密业务字段，没有独立的数据加密密钥包装层。标准信封加密明确区分 DEK 与 KEK。[Google Cloud Envelope Encryption](https://cloud.google.com/kms/docs/envelope-encryption)

M06 还包含一个可以直接确认的遗漏。`instruction.md:89` 列出13种必需审计事件，`tests/test_grader.py:847-860` 只要求12种，缺少 `PATIENT_UPDATE`。

### 🟡 MINOR

| ID | 发现 | 文件证据 | 修复方向 |
|---|---|---|---|
| L01 | Canary GUID 格式错误 | `instruction.md:1` | 当前分段长度为 `8-5-4-5-12`，且存在非十六进制字符。替换为合法唯一 UUID。 |
| L02 | 判分测试数量描述不一致 | `tests/test_grader.py:3`；`BOM.csv:11` | 文件头写36项，实际定义35项。统一统计。 |
| L03 | 工程规模说明不准确 | `BOM.csv:5`；`task.toml:12` | 已检查的 `emr` 目录16个 Python 文件共1767行，包含3个初始化文件。明确模块统计口径。 |
| L04 | 换行符与版本元数据可移植性 | `audit/mutation_report.json`；`task.toml:1-5` | 统一生成文件换行策略，补充 `.gitattributes`，明确 `[task].version`。 |

---

## 6. 发布前复核门禁

| 门禁 | 当前审计状态 |
|---|---|
| Harbor 官方配置解析成功 | ❌ FAIL |
| Docker 镜像成功构建 | ❌ 静态发现阻断项 |
| 空提交14项临床回归通过 | ⚪ 未独立验证 |
| 空提交 reward = 0.0 | ⚪ 未独立验证 |
| 参考解完整应用 | 🟢 74个差异块静态匹配 |
| 参考解 reward = 1.0 | ⚪ 未独立验证 |
| 10/10准确目标变异击杀 | 🟠 现有报告存在目标偏差 |
| 四项里程碑检查点通过 | ⚪ 文件存在，运行未验证 |
| 连续三次冷启动一致 | ⚪ 未验证 |
| 隐藏答案隔离 | 🟢 已检查源码范围通过 |
| 判分器抗篡改 | ❌ FAIL |
| 模型试做与真实遥测 | ❌ 缺失 |
| 完整性哈希清单 | ❌ 缺失 |
| GitHub 匿名拉取 | ⚪ 未验证 |

---

## 7. 最终审计意见

**当前版本为 6 BLOCKERS / 8 MAJORS / 4 MINORS。**

该任务已经具备可观的工程复杂度、跨模块依赖、动态业务测试和实际安全改造内容，具备继续完善的基础。

当前最优先的修复顺序为：

1. 修复 Harbor Schema 与 Docker 构建。
2. 建立可信判分边界，消除跳过必需验证的情况。
3. 修复参考解中的审计完整性、授权、脱敏和并发一致性问题。
4. 修正变异测试目标，重新生成真实验证报告。
5. 完成隔离模型试做、独立复审、三次冷启动及最终文件哈希核验。

**在上述阻断项关闭、实际验证证据齐全之前，不建议推送为最终交付版本，也不应保留未经证实的全绿验收声明。**

本次独立审计严格保持只读，未修改、创建或删除交付仓中的任何文件。
