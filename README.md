# CedarWorks · 收款与身份信息加密存储、脱敏展示与访问审计

字段级信封加密实现：银行账号、个人证件号、联系人手机号均以 AES-256-GCM 信封
密文存储，对外展示一律脱敏，只有 finance 角色在结算付款场景可按需查看完整银行账号，
每次查看都写入敏感访问审计表。主密钥只从环境变量（或客户云账号内的 KMS）读取，
代码与仓库中不含任何密钥字面量，也不调用任何向境外发送数据的第三方服务。

## 1. 交付范围与文件清单

| 交付物 | 文件 |
| --- | --- |
| 加解密函数 encrypt_field / decrypt_field | `app/crypto/envelope.py` |
| 脱敏函数 mask_field | `app/crypto/mask.py` |
| 手机号查重 HMAC-SHA256 哈希 | `app/crypto/hmac_hash.py` |
| 主密钥/配置装载（只读环境变量） | `app/config.py` |
| ORM 模型 payee + 审计表 | `app/models.py` |
| payee 服务（写加密 / 读脱敏 / 审计） | `app/services/payee_service.py` |
| 查看完整账号接口 | `app/api/ref.py` |
| 密钥轮换脚本（可断点续跑） | `scripts/rotate_ref_keys.py` |
| 无硬编码密钥扫描器 | `scripts/check_no_hardcoded_secrets.py` |
| 数据库迁移（建表 + 审计表） | `alembic/versions/0001_ref_core.py` |
| S2-IAM 接口桩 | `app/integrations/iam.py` |
| 测试 | `tests/` |
| 取证日志 | `docs/checks/` |

## 2. 关键设计决策

**信封加密（envelope encryption）。** 每个敏感值现场生成一个随机 256 位数据密钥
（DEK），用 AES-256-GCM 加密明文；再用带版本的密钥加密密钥（KEK，即主密钥）
对 DEK 做一次 AES-256-GCM 包裹。最终落库的令牌形如 `refenc1:<base64(JSON)>`，
内部带 `v`(key_version)、`kind`、数据 nonce/密文、包裹 nonce/包裹后的 DEK。
数据库转储离开主密钥后不可读，且每条密文自带 key_version，轮换时新旧版本可共存。

**AAD 绑定。** 数据密文的 AAD 为 `ref-field|v=<ver>|kind=<kind>`，包裹 DEK 的
AAD 为 `ref-dek|v=<ver>`，使密文无法跨字段重放或降级到旧版本而不被发现。

**主密钥来源。** `app/config.py` 只读 `REF_MASTER_KEYS`（JSON：版本→base64 32 字节主密钥）、
`REF_ACTIVE_KEY_VERSION`、`REF_PHONE_HMAC_KEY`、`REF_KMS_PROVIDER`（仅支持进程内 `env`，
不联系任何外部 KMS 服务）。所有键缺失或长度不对都会立即报错，绝不回退到内置默认值。

**脱敏规则。** 银行账号只留后 4 位；证件号只留首、尾各 1 位；手机号留前 3 位与后 4 位。
过短的值不会被完整回显（退化为只留尾部或全遮蔽）。未知字段类型直接抛错，避免新敏感字段
被悄悄明文展示。

**手机号查重。** `hmac_phone_hash` 用 `REF_PHONE_HMAC_KEY` 对规范化后的手机号做
HMAC-SHA256，输出稳定 64 位十六进制指纹，可在不存明文、不解密全表的前提下查重。

**轮换（可断点续跑）。** 每条 payee 行带 `key_version` 列作为游标。`rotate_ref_keys.py`
按 `key_version != 目标版本` 分批取行，逐行解密旧密文（用其自带旧 KEK 验证完整性）后
用新 KEK 重加密，改 `key_version` 为目标版本，**按批提交**。中途被杀只回滚当前未提交批次；
重跑从残留旧版本行继续。全部行到达目标版本后循环即空转（幂等）。

**访问审计。** `sensitive_access_logs` 记录 viewer_id、field、payee_id、reason、ip、created_at。
`POST /api/admin/ref/payees/{id}/reveal-account`：非 finance 角色 403 且不写审计；
finance 且 reason 非空 → 200 且恰好写 1 条审计；finance 但 reason 为空 → 422。

## 3. 依赖与运行环境

- Python 3.11+，FastAPI 0.115，SQLAlchemy 2.0，Alembic 1.14，cryptography 50，psycopg 3。
- 生产数据库 PostgreSQL 16（本工单为安全单，未强制 pgvector 扩展；如需向量列可另开扩展）。
- 本机验证在 PostgreSQL 16.16 实例上完成（连接串只从 `DATABASE_URL` 读取，端口由部署方提供）。

安装依赖：

```
python -m pip install -r requirements.txt
```

配置环境变量（示例键见 `.env.example`，值由部署方生成，绝不入库）：

```
# REF_MASTER_KEYS 为 JSON 映射：{"1":"<base64 32字节>","2":"<base64 32字节>"}
# 生成一把主密钥：  openssl rand -base64 32
export REF_MASTER_KEYS=...
export REF_ACTIVE_KEY_VERSION=1
export REF_PHONE_HMAC_KEY=...
export REF_KMS_PROVIDER=env
export DATABASE_URL=...   # 例如 postgresql+psycopg://<user>:<password>@<db-host>:<port>/<db>
```

数据库迁移（upgrade / downgrade 均验证通过，见 `docs/checks/alembic-pg16.log`）：

```
python -m alembic upgrade head
python -m alembic downgrade base
```

启动服务：

```
python -m uvicorn app.main:app --port 8000
```

跑测试（默认用临时 SQLite 便于快速自检；指定 `TEST_DATABASE_URL` 则对 PostgreSQL 16 跑）：

```
python -m pytest
# PostgreSQL 16 全量：
TEST_DATABASE_URL=postgresql+psycopg://<user>:<password>@<db-host>:<port>/<db> python -m pytest
```

## 4. 逐条 AC 核对表

### AC1 数据库里银行账号、证件号、手机号字段均无明文（直接查库断言）

- 实现入口：`app/services/payee_service.py` 的 `create_payee` 落库前调用
  `encrypt_field`（`app/crypto/envelope.py:57`）；列为 `app/models.py:37` 起 `ref_payees` 的三个 `*_encrypted` 列。
- 测试：`tests/test_ac1_no_plaintext.py::test_ac1_no_plaintext_in_database`、`::test_ac1_stored_columns_are_envelope_tokens`（2 例）。
- 做法：插入已知明文 `1234567890123456` / `110101199001011234` / `13800138000`，再用原生 SQL
  `SELECT ... LIKE '%<plaintext>%'` 直接查原始列，断言命中数 `bank_hits=0 / idn_hits=0 / phone_hits=0`，
  并断言整行任意列不含这三个串；同时解密回来 `decrypt_field(...) == 原文`（等价性）。
- 判定依据（实测）：`docs/checks/ac1-pg16.log` → `2 passed`。

### AC2 密钥轮换脚本中途中断后重跑，全部记录都能用新密钥解密（有测试）

- 实现入口：`scripts/rotate_ref_keys.py` 的 `rotate`（`scripts/rotate_ref_keys.py:50`），按 `key_version` 分批 + 按批提交。
- 测试：`tests/test_ac2_rotation.py::test_ac2_interrupt_then_resume`、`::test_ac2_idempotent_second_run`（2 例）。
  测试构造 25 条记录，`fail_after=7` 在第 1 批提交前抛异常模拟中断（当前批回滚），随后重跑至结束。
- 判定依据（实测）：断言「新密钥解密失败记录数 `bad==0`」「全部记录 `key_version==2` 且每个密文 `v==2`」
  「记录总数不变」「第二次运行 `processed==0`」；`docs/checks/ac2-pg16.log` → `2 passed`。
- 额外真实脚本级取证（非单测）：`docs/checks/ac2-cli-rotation.log` 用真实命令行
  `python scripts/rotate_ref_keys.py --target-version 2 --batch 5 --fail-after 12` 模拟中断（退出码非 0），
  再跑 `--target-version 2 --batch 5` 恢复 → `rotated_rows=20 remaining_old_version=0`；
  校验脚本输出 `total=30 decrypt_failures=0 wrong_version=0`。

### AC3 非 finance 调用查看完整账号接口返回 403；finance 查看后审计表增加一条（有测试）

- 实现入口：`app/api/ref.py` 的 `reveal_bank_account`（`app/api/ref.py:39`）；审计表 `app/models.py:51` 起 `sensitive_access_logs`。
- 测试：`tests/test_ac3_reveal.py`（共 8 例，参数化）：
  - 非 finance 角色矩阵 `admin / viewer / finance_readonly / 空` → 状态码 403 且审计行数增量 0。
  - finance + reason → 状态码 200，审计行数增量 1，且该行 viewer_id/field(`bank_account`)/payee_id/reason/ip 与请求一致。
  - finance 无 reason（`{"reason":""}` 与 `{}`）→ 422/400 且审计行数增量 0。
  - 脱敏视图 `GET /payees/{id}` 返回 `************3456`，响应体中不含完整账号。
- 判定依据（实测）：`docs/checks/ac3-pg16.log` → `8 passed`。

### AC4 代码中无硬编码密钥，grep 检查结果附在 PR

- 实现入口：`scripts/check_no_hardcoded_secrets.py`，用正则扫描仓库中全部 `.py` / `.md` / `.env.example`。
- 测试：`tests/test_ac4_secret_scan.py::test_ac4_repo_has_no_hardcoded_secrets`、
  `::test_ac4_reverse_control_detects_planted_secret`（2 例）。
- 扫描结果（可直接复算）：`docs/checks/ac4-scan.log` →

```
scanned_files=31 findings=0
RESULT: PASS (no hardcoded secrets)
```

- 反向对照（证明扫描器有效）：在临时文件 `tests/_reverse_control_planted.py` 放一个明显假的
  base64 主密钥字面量后重扫 → `findings=1`，命中 `hardcoded_master_key`；`docs/checks/ac4-reverse-control.log` 留存。
  该临时文件扫描后即删除，**不进入主分支**；单测 `test_ac4_reverse_control_detects_planted_secret`
  在运行时临时生成并清理同样的假串，保证可复算。
- 判定依据（实测）：`docs/checks/ac4-pg16.log` → `2 passed`。

## 5. 逐条复跑路径与预期输出

前提：设置好 `REF_MASTER_KEYS` / `REF_ACTIVE_KEY_VERSION` / `REF_PHONE_HMAC_KEY` / `DATABASE_URL`（或其测试库 `TEST_DATABASE_URL`）。

| AC | 复跑命令 | 预期末几行 |
| --- | --- | --- |
| AC1 | `python -m pytest tests/test_ac1_no_plaintext.py -v` | `2 passed` |
| AC2 | `python -m pytest tests/test_ac2_rotation.py -v` | `2 passed` |
| AC2(脚本) | `python scripts/rotate_ref_keys.py --target-version 2 --batch 5 --fail-after 12` 后重跑 `--batch 5` | `rotated_rows=<N> remaining_old_version=0 target_version=2` |
| AC3 | `python -m pytest tests/test_ac3_reveal.py -v` | `8 passed` |
| AC4 | `python scripts/check_no_hardcoded_secrets.py --root . --exclude-fixtures` | `scanned_files=.. findings=0` / `RESULT: PASS` |
| AC4(反向) | 放临时假串后 `python scripts/check_no_hardcoded_secrets.py --root .` | `findings=1` / `RESULT: FAIL` |
| 全量 | `python -m pytest`（PG16） | `30 passed` |
| 迁移 | `python -m alembic upgrade head` / `downgrade base` | 退出码 0 |

实测本机 PostgreSQL 16.16 全量：`30 passed, 1 warning in 37.01s`（`docs/checks/pytest-pg16.log`）。

## 6. 依赖对接点（S2-IAM 接口桩）

- `app/integrations/iam.py` 的 `get_current_principal` 是**接口桩**：从请求头 `X-User-Id`、
  `X-User-Roles`（逗号分隔）、`X-Org-Id` 解析出 `Principal(user_id, roles, org_id)`，
  并暴露 `has_role("finance")`。
- **对接点**：S2-IAM 工单落地后，用真实客户端替换 `get_current_principal` 的实现即可，
  其余代码只依赖 `Principal` 结构，不改接口调用方。数据范围（org/site）同样由该桩透传。

## 7. 安全与合规说明

- 主密钥、HMAC 密钥只从环境变量读取，仓库不含任何密钥字面量；`.env.example` 仅列键名。
- 不引入向境外发送数据的 SDK；KMS 仅支持进程内 `env` 提供者。
- 测试数据全部为明显虚构值（如 `1234567890123456`），不含任何真实个人信息或客户名称。
- 完整银行账号仅在 finance + reason 场景、经审计后才返回；普通读取一律脱敏。
