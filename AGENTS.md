# AGENTS.md — ClawHunt Order `#17201`（Harbor B4 医疗 EMR 安全加固与合规改造）

> 本文档为订单 `#17201`（`[客户代发] B4 安全加固与合规改造·医疗 EMR·专家·#08188`，托管成交价 `$102.00`）的唯一工程契约与质量门禁，适用于本单的开发构建、自动化验真、`gpt-6.3-astra` 盲测试做及独立红队复核。

---

## 1. 路径与隔离铁律

1. **零 C 盘写入**：本单一切源码、沙箱、日志、构建缓存均位于 `../`（纯 ASCII 路径）。
2. **交付仓与运行沙箱物理隔离**：
   - `./`：最终推送至公开 GitHub 仓库 `https://github.com/aDragon0707/clawhunt-delivery-17201` 的纯净 Harbor 1.0 任务包。
   - `../ops/`：本地构建中间态、隔离盲测沙箱（`ops/trial_sandbox/`）与原始调试日志，**严禁**混入交付仓。
3. **零真实敏感数据与零凭据泄露**：
   - 所有医院、医护、患者（MRN/SSN/DOB/电话/邮箱/地址/病历正文）均为 **100% 合成虚构数据**。
   - 严禁在仓库任何文件、Git 提交或试做日志中出现真实 API Key、Token、本机用户名绝对路径或个人隐私。

---

## 2. 官方 Harbor 1.0 目录契约

交付仓 `harbor_b4_17201/` 严格遵循 Harbor 1.0 标准结构：

- `task.toml`：`schema_version = "1.4"`、`version = "1.0"`，完整声明 `[task]`、`[metadata]`、`[verifier]`、`[agent]`、`[environment]`。
- `instruction.md`：顶部含唯一 Canary GUID；清晰给出背景、架构说明、API/数据库契约、合规目标与分阶段里程碑；**严禁泄露** `solution/`、`tests/` 内部实现细节或测试专用常量。
- `environment/Dockerfile` + `environment/requirements.txt` + `environment/workspace/`：
  - 镜像基于 `python:3.12-slim`，锁定 `cryptography` 与 `pytest` 版本，构建期完成依赖安装与初始数据库建库，运行期 **100% 离线确定性复现**。
  - 镜像内**绝不包含** `solution/`、`tests/test_grader.py`、`milestones/checkpoints/` 或任何参考答案。
- `solution/solve.sh` + `solution/reference.patch`：
  - 最小侵入参考补丁 + 幂等迁移脚本（执行历史明文 PHI 迁密与 `v1 -> v2` KEK 轮换 + 审计链校验），在干净基线上执行后必须使全部判分测试 `100% PASS`。
- `tests/test.sh` + `tests/test_grader.py` + `tests/test_mutations.py`：
  - `tests/test.sh` 为 Harbor 标准判分入口，必须同时写出 `/logs/verifier/reward.txt`（`1.0` 或 `0.0`）与 `/logs/verifier/reward.json`（含 `reward` 及 `m1`/`m2`/`m3`/`m4`/`regression` 分维得分）。
  - `tests/test_grader.py` 为黑盒攻防与合规验真套件：所有测试必须**在运行时动态创建新患者/新病历/新跨院授权/新破窗/新密钥轮换/直接篡改 SQLite 行**，彻底免疫硬编码作弊解。
  - `tests/test_mutations.py` 对参考解自动注入 10 组定向缺陷变异体，断言 **10/10（100%）变异体击杀率**并输出 `audit/mutation_report.json`。

---

## 3. 工程耦合与 4 阶段里程碑（M1 → M2 → M3 → M4）

MedVault EMR 为区域医疗集团（3 家虚构医院、6 类角色、13 张 SQLite 核心表、14 个 Python 模块、18+ REST API 端点）的真实多模块工程，**绝非「移除开源实现再补规格」式造题**：

| 里程碑 | 核心目标 | 前置依赖 | 必须通过的检查点 |
|---|---|---|---|
| **M1** | 认证加固（禁用 `alg=none`、PBKDF2、令牌吊销、防爆破锁定、防 Mass Assignment 提权）+ SQLi 与路径穿越/软链接逃逸彻底根除 | 无 | `milestones/checkpoints/check_m1.py` |
| **M2** | 跨院租户隔离 + 诊疗团队 ABAC + 时效性跨院转诊授权（`consent_grants`）+ 42 CFR Part 2 高敏病历（精神科/HIV/成瘾）最小必要分级 + 时效受控临床破窗（`break_glass`） | 依赖 **M1** 可信身份上下文与参数化数据层 | `milestones/checkpoints/check_m2.py` |
| **M3** | AES-256-GCM 静态 PHI 信封加密（带 AAD 防密文替换）+ HMAC-SHA256 盲索引 MRN 查询 + 历史明文迁密与 `v1→v2` 零停机 KEK 轮换 + HIPAA Safe-Harbor 18 项脱敏（含 >89 岁归并 `90+`）+ CSV 公式注入防护 + 零 PHI 日志与安全响应头 | 依赖 **M1** 安全数据层与 **M2** 最小必要角色视图 | `milestones/checkpoints/check_m3.py` |
| **M4** | 防篡改 HMAC-SHA256 哈希链审计日志 + SQLite `BEFORE UPDATE/DELETE` 不可变触发器 + `/api/v1/compliance/audit/verify` 篡改精确定位 + 14 项既有临床业务全量零回归 | 依赖 **M1 + M2 + M3** 全链路事件入链 | `milestones/checkpoints/check_m4.py` |

---

## 4. 双阶段 GPT（`gpt-6.3-astra` via Codex CLI）验证与审校协议

1. **Pass A — 隔离盲测试做（满足验收 5「模型试做」与验收 4「时间/等待/Token 记录」）**：
   - 将 **仅含** `instruction.md` 与基线 `environment/workspace/` 的洁净副本拷至 `../ops/trial_sandbox/`（严禁存在 `solution/`、`tests/`、`milestones/`）。
   - 使用 `cmd /c codex exec -m gpt-6.3-astra --skip-git-repo-check -C ../ops/trial_sandbox -s danger-full-access --json` 独立执行试做，完整记录起止时间戳、耗时、等待时长与真实 token 消耗。
   - 试做完成后用 `tests/test_grader.py` 与 `check_m1..m4.py` 客观评分，将结果、patch diff 与脱敏统计归档至 `audit/model_trial_report.md`、`audit/model_trial_raw/` 与 `milestones/telemetry_log.json`。
2. **Pass B — 独立红队与反作弊审校（满足验收 5「反作弊审计」及交付前质量兜底）**：
   - 将构建完成的整个 `harbor_b4_17201/` 交由 `cmd /c codex exec -m gpt-6.3-astra` 扮演严苛第三方审计员，逐项检查：
     - 是否存在泄题或答案硬编码；
     - 判分测试是否存在可被空实现/mock/改测试文件绕过的作弊口；
     - 6 条 ClawHunt 验收标准与中标书承诺是否逐项闭环；
     - 全仓是否存在密钥、隐私或坏链。
   - 任何 blocker 或 major 发现必须当场修复并重跑全套验证，最终落盘 `audit/anti_cheat_audit.md` 与 `audit/gpt_review_report.md`。

---

## 5. 发布前硬性门禁（全绿才允许推送与提交）

- [ ] **空提交基线**：14 项临床业务回归 `PASS`，`tests/test_grader.py` `FAIL`（`reward = 0.0`）。
- [ ] **参考解 `solution/solve.sh`**：在洁净基线上一键执行无错，`tests/test_grader.py` **100% PASS**（`reward = 1.0`），14 项临床业务回归 `100% PASS`。
- [ ] **变异测试 `tests/test_mutations.py`**：**10 / 10（100%）变异体击杀**，`audit/mutation_report.json` 落盘。
- [ ] **里程碑检查点**：`check_m1.py` .. `check_m4.py` 全部通过，`milestones/dependency_graph.mmd` 与 `telemetry_log.json` 齐全。
- [ ] **冷启动复现**：Docker 容器（或已说明的干净环境）连续 **3 次冷启动** 结果 100% 一致。
- [ ] **GPT 双阶段记录齐全**：盲测试做报告 + 红队反作弊审计报告均已落盘且零未闭环 blocker。
- [ ] **合规与哈希**：`PROVENANCE_AND_LICENSE.md`、`BOM.csv`、`SHA256SUMS.txt` 齐全，敏感信息扫描 0 命中，GitHub 匿名拉取核验通过。
