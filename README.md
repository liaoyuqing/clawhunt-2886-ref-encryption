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
| 本地 PostgreSQL（Docker，可选） | `docker-compose.yml` |
| 本地密钥生成（标准库，不落盘） | `scripts/gen_keys.py` |
| 离线自检（不连数据库） | `scripts/offline_selfcheck.py` |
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

轮换的两个易错点在本实现中被显式处理：

1. **软删除行也要轮换。** 取行与「剩余旧版本数」统计都不带 `deleted_at` 过滤
   （`scripts/rotate_ref_keys.py:86` 的 `_pending`，过滤条件在 `scripts/rotate_ref_keys.py:91`）。软删除的收款方仍是加密记录，
   主密钥退役后它同样必须能解密；若统计把软删除行排除，脚本会报 `remaining_old_version=0`
   而库里仍有旧密钥密文。
2. **加密用的是「目标版本」密钥，不是「当前激活版本」。** `encrypt_field` 新增
   `version=` 形参（`app/crypto/envelope.py:57`），轮换时显式传 `version=target_version`
   （`scripts/rotate_ref_keys.py:76`），并在写库前断言新令牌自带的 `v` 确实等于目标版本
   （`scripts/rotate_ref_keys.py:77`）。真实运维顺序通常是「先跑轮换、再把
   `REF_ACTIVE_KEY_VERSION` 调高」，此时若沿用激活版本，行会被标成目标版本而密文仍在旧
   KEK 下，旧密钥一退役这些行就永久失读。
3. **轮完自检。** `verify()`（`scripts/rotate_ref_keys.py:142`）遍历全部行，分别统计
   「列版本不符」`rows_off_version` 与「令牌密文版本不符」`tokens_off_version`，
   任一非 0 则命令行退出码为 2，便于运维重跑。

**访问审计。** `sensitive_access_logs` 记录 viewer_id、field、payee_id、reason、ip、created_at。
`POST /api/admin/ref/payees/{id}/reveal-account`：非 finance 角色 403 且不写审计；
finance 且 reason 合法 → 200 且恰好写 1 条审计；finance 但 reason 为空 → 422。
reason 入库前会先 `strip()`，长度上限 200 字符，且拒绝任何 C0 控制字符/DEL——
空串、超长、带换行或 NUL 的请求一律 422 且不写审计，避免审计表被塞入不可读或
可伪造换行的文本（`app/api/ref.py` 的 `_clean_reason`）。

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
# 一次性生成两把 32 字节主密钥（v1、v2）与手机号 HMAC key；只打印、不落盘：
python scripts/gen_keys.py

# 把上面输出的四行粘到当前 shell（或按 .env.example 写成 .env）：
export REF_MASTER_KEYS='{"1":"<gen_keys 输出>","2":"<gen_keys 输出>"}'
export REF_ACTIVE_KEY_VERSION=1
export REF_PHONE_HMAC_KEY='<gen_keys 输出>'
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

跑测试，两种跑法都应当是绿的：

```
# 1) 不接数据库：SQLite 回退，只有 UUID 直查等 PostgreSQL 专属用例被跳过
python -m pytest
# 期望末行：36 passed, 1 skipped（跳过项的 reason 写明需要 PostgreSQL 16）

# 2) 接 PostgreSQL 16（TEST_DATABASE_URL 优先，其次 DATABASE_URL）：
TEST_DATABASE_URL=postgresql+psycopg://<user>:<password>@<db-host>:<port>/<db> python -m pytest
# 期望末行：37 passed
```

标记为 `pg_only` 的用例需要 PostgreSQL 的 UUID 参数绑定与原生 SQL 语义；SQLite 下自动跳过，
并在 summary 的 skip 列表里给出原因。

### 从零复现（Docker，可选）

本机没有现成 PostgreSQL 时，用 `docker-compose.yml` 起一个 `postgres:16`（库名 `ref`，
带 `pg_isready` 健康检查，映射 5432）：

```
docker compose up -d            # 期望：postgres 容器启动
docker compose ps               # 期望：postgres ... (healthy)
python -m pip install -r requirements.txt
python scripts/gen_keys.py      # 打印 REF_MASTER_KEYS / REF_ACTIVE_KEY_VERSION / REF_PHONE_HMAC_KEY / REF_KMS_PROVIDER
export DATABASE_URL=postgresql+psycopg://ref:ref_local_dev_only@127.0.0.1:5432/ref
python -m alembic upgrade head  # 期望：INFO ... Running upgrade  -> 0001_ref_core
python -m pytest                # 期望：37 passed
```

说明：本交付的实测跑在已有 PostgreSQL 16.16 实例上，**当前开发机没有 Docker**
（`docker` 命令不存在），因此 `docker-compose.yml` 未在本机执行，上面的步骤按标准
`postgres:16` 镜像编写；已有 PostgreSQL 16 的读者可跳过第一步，直接设置 `DATABASE_URL`。
不依赖数据库的密码原语可用 `python scripts/offline_selfcheck.py` 自检（见下节）。

## 4. 逐条 AC 核对表

### AC1 数据库里银行账号、证件号、手机号字段均无明文（直接查库断言）

- 实现入口：`app/services/payee_service.py` 的 `create_payee` 落库前调用
  `encrypt_field`（`app/crypto/envelope.py:57`）；列为 `app/models.py:37` 起 `ref_payees` 的三个 `*_encrypted` 列。
- 密码原语：`encrypt_field` 每个值现场生成随机 256 位 DEK，用 AES-256-GCM 加密明文
  （AAD `ref-field|v=<ver>|kind=<kind>`），再用该版本 KEK 以 AES-256-GCM 包裹 DEK
  （AAD `ref-dek|v=<ver>`），落库令牌为 `refenc1:<base64(JSON)>`，内含 `v/kind/dn/dc/wn/wd`。
  `decrypt_field`（`app/crypto/envelope.py:119`）按令牌自带 `v` 选 KEK；密钥缺失抛 `ConfigError`，
  密文被篡改抛 `DecryptionError`（`authentication failed: wrong key or tampered token`）。
- 脱敏与查重：`mask_field`（`app/crypto/mask.py:51`）银行账号留后 4、证件号留首尾各 1、手机号留前 3 后 4，
  过短值退化遮蔽；`hmac_phone_hash`（`app/crypto/hmac_hash.py`）对规范化手机号做 HMAC-SHA256，
  输出 64 位十六进制指纹，不可逆，只用于查重。
- 测试：`tests/test_ac1_no_plaintext.py::test_ac1_no_plaintext_in_database`、`::test_ac1_stored_columns_are_envelope_tokens`（2 例）。
- 做法：插入已知明文 `1234567890123456` / `110101199001011234` / `13800138000`，再用原生 SQL
  `SELECT ... LIKE '%<plaintext>%'` 直接查原始列，断言命中数 `bank_hits=0 / idn_hits=0 / phone_hits=0`，
  并断言整行任意列不含这三个串；同时解密回来 `decrypt_field(...) == 原文`（等价性）。
- 判定依据（实测）：`docs/checks/ac1-pg16.log` → `2 passed`。

### AC2 密钥轮换脚本中途中断后重跑，全部记录都能用新密钥解密（有测试）

- 实现入口：`scripts/rotate_ref_keys.py` 的 `rotate`（`scripts/rotate_ref_keys.py:94`），按 `key_version` 分批 + 按批提交；
  取行与剩余统计走 `_pending`（`scripts/rotate_ref_keys.py:86`），**不带 `deleted_at` 过滤**，软删除行同样轮换。
- 单测（4 例，`tests/test_ac2_rotation.py`）：
  - `test_ac2_interrupt_then_resume`——25 条记录，`batch_size=5 fail_after=7` 在提交前抛异常模拟中断，
    重跑至结束；断言「新密钥解密失败数 `bad==0`」「全部记录 `key_version==2` 且每个密文 `v==2`」「记录总数不变」。
  - `test_ac2_idempotent_second_run`——第二次运行 `processed==0`、`remaining==0`。
  - `test_ac2_soft_deleted_rows_are_rotated`——25 条中 6 条置 `deleted_at`，中断后重跑；
    断言「含软删除的全部行 `key_version==2`」「每个密文 `v==2` 且用新密钥解密成功」「`remaining_old_version==0`」
    「行数不变（含软删除行数仍为 6）」「`verify()` 返回 `(0, 0)`」。
  - `test_ac2_seals_with_target_key_when_active_version_differs`——`active_key_version=1` 时轮换到 2；
    断言每行 `key_version==2`、每个密文 `v==2`，且**只用旧 KEK 的配置解密会抛 `DecryptionError`**
    （证明密文确实由目标密钥封装，而不是「行标成 2、密文还在 v1」），目标密钥可正常解出原文。
- 判定依据（实测）：`docs/checks/ac2-pg16.log` → `4 passed`；上列断言的实测数值均来自该日志与
  `docs/checks/ac2-cli-rotation.log`（脚本级：`decrypt_failures=0` / `rows_off_version=0` /
  `tokens_off_version=0` / `old_key_still_opens=0`）。
- 真实脚本级取证（非单测，30 行含 8 行软删除，轮换期间 `REF_ACTIVE_KEY_VERSION` 故意保持 1；
  由 `scripts/ac2_rotation_cli_check.py` 生成，设好环境变量即可原样复跑）：
  `docs/checks/ac2-cli-rotation.log` → 第 1 次 `--batch 10 --fail-after 12` 中断（`run1_exit=1`），
  第 2 次续跑 `rotated_rows=20 remaining_old_version=0 rows_off_version=0 tokens_off_version=0`（`run2_exit=0`），
  第 3 次 `rotated_rows=0`（幂等），校验输出
  `verify total_rows=30 soft_deleted_rows=8 decrypt_failures=0 rows_off_version=0 tokens_off_version=0 old_key_still_opens=0`，
  末行 `RESULT: PASS`。

### AC3 非 finance 调用查看完整账号接口返回 403；finance 查看后审计表增加一条（有测试）

- 实现入口：`app/api/ref.py` 的 `reveal_bank_account`（`app/api/ref.py:39`）；审计表 `app/models.py:51` 起 `sensitive_access_logs`。
- 测试：`tests/test_ac3_reveal.py`（共 13 例，参数化）：
  - 非 finance 角色矩阵 `admin / viewer / finance_readonly / 空` → 状态码 403 且审计行数增量 0。
  - finance + reason → 状态码 200，审计行数增量 1，且该行 viewer_id/field(`bank_account`)/payee_id/reason/ip 与请求一致。
  - finance 无 reason（`{"reason":""}` 与 `{}`）→ 422/400 且审计行数增量 0。
  - 脱敏视图 `GET /payees/{id}` 返回 `************3456`，响应体中不含完整账号。
  - reason 加固：strip 后为空、超过 200 字符、含 C0 控制字符或 DEL 一律 422 且审计增量为 0
    （`test_ac3_reason_rejected_when_too_long_or_has_control_chars`，4 组参数化）；
    首尾空格被 strip 后才入库、恰好 200 字符可通过（`test_ac3_reason_trimmed_and_length_cap_boundary`）。
- 判定依据（实测）：`docs/checks/ac3-pg16.log` → `13 passed, 1 warning`。

### AC4 代码中无硬编码密钥，grep 检查结果附在 PR

- 实现入口：`scripts/check_no_hardcoded_secrets.py`，用正则扫描仓库中全部 `.py` / `.md` / `.env.example`。
- 测试：`tests/test_ac4_secret_scan.py::test_ac4_repo_has_no_hardcoded_secrets`、
  `::test_ac4_reverse_control_detects_planted_secret`（2 例）。
- 扫描结果（可直接复算）：`docs/checks/ac4-scan.log` →

```
scanned_files=32 findings=0
RESULT: PASS (no hardcoded secrets)
```

- 反向对照（证明扫描器有效）：在临时文件 `tests/fixtures/reverse_control/planted_fake_secret.py` 放一个明显假的
  base64 主密钥字面量后重扫 → `findings=1`，命中 `hardcoded_master_key`；`docs/checks/ac4-reverse-control.log` 留存。
  该临时文件扫描后即删除，**不进入主分支**；单测 `test_ac4_reverse_control_detects_planted_secret`
  在运行时临时生成并清理同样的假串，保证可复算。
- 判定依据（实测）：`docs/checks/ac4-pg16.log` → `2 passed`。

## 5. 逐条复跑路径与预期输出

前提：设置好 `REF_MASTER_KEYS` / `REF_ACTIVE_KEY_VERSION` / `REF_PHONE_HMAC_KEY` / `DATABASE_URL`（或其测试库 `TEST_DATABASE_URL`）。

| AC | 复跑命令 | 预期末几行 |
| --- | --- | --- |
| AC1 | `python -m pytest tests/test_ac1_no_plaintext.py -v` | `2 passed` |
| AC2 | `python -m pytest tests/test_ac2_rotation.py -v` | `4 passed` |
| AC2(脚本) | `python scripts/rotate_ref_keys.py --target-version 2 --batch 10 --fail-after 12` 后重跑 `--batch 10` | `rotated_rows=20 remaining_old_version=0 rows_off_version=0 tokens_off_version=0 target_version=2` |
| AC2(可复算脚本) | `REF_ACTIVE_KEY_VERSION=1 python scripts/ac2_rotation_cli_check.py`（真实 PG16，自建 30 行含 8 行软删除） | 两次重置后 `rotated_rows=20`、`remaining_old_version=0`；`verify total_rows=30 soft_deleted_rows=8 ... old_key_still_opens=0`；`RESULT: PASS` |
| AC3 | `python -m pytest tests/test_ac3_reveal.py -v` | `13 passed` |
| AC4 | `python scripts/check_no_hardcoded_secrets.py --root . --exclude-fixtures` | `scanned_files=.. findings=0` / `RESULT: PASS` |
| AC4(反向) | 放临时假串后 `python scripts/check_no_hardcoded_secrets.py --root .` | `findings=1` / `RESULT: FAIL` |
| 离线自检 | `python scripts/offline_selfcheck.py`（不连数据库） | 每条 `CASE=... ACTUAL=... PASS`，末行 `OFFLINE_SELFCHECK_OK` |
| 全量（无数据库） | `python -m pytest`（不设 DB 环境变量） | `36 passed, 1 skipped` |
| 全量（PG16） | `TEST_DATABASE_URL=... python -m pytest` | `37 passed` |
| 迁移 | `python -m alembic upgrade head` / `downgrade base` | 退出码 0 |

实测本机 PostgreSQL 16.16 全量：`37 passed, 1 warning in 172.02s`（`docs/checks/pytest-pg16.log`）；
不接数据库的默认跑法：`36 passed, 1 skipped, 1 warning in 2.39s`（`docs/checks/pytest-nodb.log`，
skipped 为 `pg_only` 标记的 UUID 直查用例）。为避免与其他交付并发争用，测试表建在独立 schema
`pid2886r4` 中，跑完即 DROP。
`scripts/ac2_rotation_cli_check.py` 在默认 cp936 控制台（不设 `PYTHONIOENCODING`）跑出的末行是
`RESULT: PASS`、`EXIT=0`（`docs/checks/ac2-cli-rotation.log`）。
`python scripts/offline_selfcheck.py` 的完整输出存于 `docs/checks/offline-selfcheck.log`（末行 `OFFLINE_SELFCHECK_OK`）。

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
