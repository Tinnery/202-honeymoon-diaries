# AGENTS.md

> **Agent 执行约束。修改前先读此文件。**

---

## A. 修改边界

- 不得擅自修改、删除或重写 \`entries/\`、\`assets/\`、\`data/\`、\`research/\` 下的创作内容。
- 不得为技术维护清理与当前任务无关的文件。
- 不得新增 \`ARCHITECTURE.md\`、\`OPERATIONS.md\`、\`DEPLOYMENT.md\` 等技术文档。

## B. 脚本与测试入口

| 文件 | 路径 |
|------|------|
| 基础设施探针 | \`.github/scripts/pro_infrastructure_probe.py\` |
| 探针测试 | \`.github/scripts/test_probe.py\` |
| RustFS 单对象读取与加密探针 | \`.github/scripts/rustfs_object_get.py\` |
| RustFS 探针测试 | \`.github/scripts/test_rustfs_object_get.py\` |
| 探针工作流 | \`.github/workflows/pro-infrastructure.yml\` |
| 只读查询程序 | \`.github/scripts/db_reader.py\` |
| 只读查询测试 | \`.github/scripts/test_db_reader.py\` |
| 请求加密公钥 | \`.github/scripts/db_reader_request_public.pem\` |
| DB Reader 密钥配对验证工作流 | \`.github/workflows/db-reader-key-check.yml\` |
| 扩展仓矩阵开发网关 | \`.github/scripts/extended_matrix_dev.py\` |
| 扩展仓矩阵开发测试 | \`.github/scripts/test_extended_matrix_dev.py\` |
| 扩展仓矩阵开发工作流 | \`.github/workflows/extended-matrix-dev.yml\` |
| NooShare Monorepo CI | \`.github/scripts/nooshare_monorepo_ci.py\` |
| NooShare Monorepo CI tests | \`.github/scripts/test_nooshare_monorepo_ci.py\` |
| Schema migration executor | \`.github/scripts/schema_migrate.py\` |
| Migration request validator | \`.github/scripts/schema_migrate_request.py\` |
| Schema migration tests | \`.github/scripts/test_schema_migrate.py\` |
| Migration request tests | \`.github/scripts/test_schema_migrate_request.py\` |
| Hybrid encrypted artifact helper | \`.github/scripts/private_artifact.py\` |
| Encrypted artifact tests | \`.github/scripts/test_private_artifact.py\` |
| NooShare Monorepo CI workflow | \`.github/workflows/nooshare-monorepo-ci.yml\` |
| Schema migration workflow | \`.github/workflows/schema-migrate.yml\` |

静态脚本测试：

\`\`\`bash
cd .github/scripts && python -m pytest \\
  test_probe.py test_db_reader.py test_rustfs_object_get.py \\
  test_extended_matrix_dev.py test_private_artifact.py \\
  test_nooshare_monorepo_ci.py test_schema_migrate.py \\
  test_schema_migrate_request.py -v
\`\`\`

## C. 数据库安全

- PostgreSQL 连接配置由 GitHub Environment Secrets 提供：\`TUNNEL_CONFIG\` 包含 stunnel 主机与 PSK；\`PG_CONFIG\` 用于基础设施探针及经授权的 live migration；\`NOOSHARE_RO_PG_CONFIG\` 专供加密 DB Reader 与 Schema verify，必须使用专用 `nooshare_ro` 角色；\`RUSTFS_CONFIG\` 仅包含 RustFS Access Key 与 Secret Key；对象读取探针固定 bucket `ju-data` 和本地 stunnel 端口 `15500`。不得硬编码凭据，也不得用 `PG_CONFIG` 替代只读读取凭据。
- 解密只读查询请求的私钥使用独立 Secret \`DB_READER_REQUEST_PRIVATE_KEY\`；它不得提供给迁移或测试脚本。
- 只读读取路径必须以连接级 \`default_transaction_read_only=on\` 和每个查询事务的 \`SET TRANSACTION READ ONLY\` 为执行边界。角色审计仍拒绝 superuser、建库/建角色、Schema/表写入及提权等不适合该读取路径的能力；**单独拥有 Sequence 的 \`USAGE\` / \`UPDATE\` 权限不再阻断普通白名单 SELECT**，只作为审计事实保留。
- 不得把"只读查询可用"解释为 \`ci\` 是全局角色级只读账号；Sequence 授权只在非只读事务或写入工作负载下有意义。
- 不得在日志、终端输出、测试报告和提交中泄露凭据、连接信息或业务记录。
- 探针和加密只读查询程序禁止执行 DDL、DML、任意 SQL 或某个写入操作。数据库集成测试只能使用 Workflow 内临时、可丢弃的 PostgreSQL 服务；不得把 \`TUNNEL_CONFIG\`、\`PG_CONFIG\` 或 \`RUSTFS_CONFIG\` 注入被检出仓库的测试代码。
- Public 仓库的查询请求必须加密；查询结果必须使用单次请求接收方公钥加密后才能上传 Artifact。
- 从 private Matrix Repo 或 Pro RustFS 读取完整对象时，Artifact 必须只包含接收方公钥加密后的密文与脱敏 Manifest；禁止将明文对象上传到本 Public 仓库的 Actions Artifact。接收方私钥不得进入 Workflow、Secret、日志、Issue、PR 或 Artifact。
- 不得将明文查询结果写入日志、Artifact、Issue、PR 或仓库文件。
- 查询必须限定授权 Schema、已验证字段、最大行数、最大输出大小和 statement timeout。

## D. Extended Matrix Dev Gateway

202 是 Matrix 的**扩展仓**开发执行入口，不是 \`workspace.yaml\` 成员仓、系统设计权威或长期源码副本。它服务于七仓核心矩阵之外的扩展仓库（如 \`nooshare-extraction\`、\`nooshare-annual-semi\`、\`nooshare-research\` 等）。

与 \`101-marriage-proposals\` 的分工：
- **101**：服务七仓核心矩阵（Acquisition、Ingestion、Warehouse、Topology、Indicators、Strategy、Backtest）
- **202**：服务七仓之外的扩展仓库

它只按请求锁定的完整 Git Commit SHA 从 Matrix 仓库直接 checkout 源码、测试与 Fixture；不使用 Source Export Bundle，也不以分支名 / 当前 HEAD 代替固定 SHA。

\`MATRIX_REPO_READ_TOKEN\` 只用于源码获取步骤，授权范围应限于 Matrix 仓库 Contents: Read。检出完成后不得保留 Git 凭据；测试步骤不得获得该 Token、Pro 数据库配置或 \`DB_READER_REQUEST_PRIVATE_KEY\`。不得把私有仓库源码上传为 202 公共仓库的 Actions Artifact。

跨仓测试分两类：
- 纯代码 / 本地数据库集成测试：在 GitHub Actions 临时 Runner 和临时 PostgreSQL 服务中执行，测试结束即销毁。
- 需要访问 Pro 数据库的只读任务：继续使用现有加密请求、白名单查询和只读事务；不执行成员仓库代码。
- 对 Pro 数据库的写入型集成测试暂不开放。必须先有明确的隔离测试 Schema / 清理与恢复合同及独立验证；不得把 Pro 数据库凭据暴露给任意仓库测试进程。

Issue 驱动的 Extended Matrix Dev 请求必须由仓库所有者发起，使用严格 JSON Schema，且每个参与仓库提供完整 40 位 Commit SHA。只接受显式 allowlist 内的扩展 Matrix Repo。Fixture、子模块或 LFS 内容若未完整获取，任务必须失败而不是宣称源码完整。

测试执行不接受 Issue 中的任意 Shell 命令；测试 Profile 和命令映射由本仓库版本控制的可信脚本维护。报告必须列明每个 Repo 的 Commit SHA、测试命令、通过/失败/跳过数量和未运行原因。

## E. NooShare Monorepo CI 与 Schema Migration

- \`Tinnery/nooshare\` 是独立试验仓，不是 Matrix 成员、系统设计权威，也不替代 101 七仓网关。其源码按请求中的完整 SHA 检出，不使用可变分支作为集成测试输入。
- NooShare CI Issue 使用 \`[nooshare-monorepo-ci]\` 和一个 fenced JSON 对象，字段为 \`schema_version=nooshare.monorepo-ci.request.v2\`、\`repository=Tinnery/nooshare\`、\`profile=unit|quant-db-integration|full\`、完整 40 位 \`commit\` 和单次请求的 \`diagnostic_public_key_b64\`。仅接受仓库所有者发起的请求。
- \`MATRIX_REPO_READ_TOKEN\` 仅提供给固定 SHA fetch 步骤；使用临时 Git HTTP extra-header，不得把 Token 放进 remote URL、命令参数或日志。检出完成后不得保留 Git 凭据；测试不获得 Token、Pro 数据库配置或私钥。
- 测试只使用 Workflow 内临时、可丢弃的 PostgreSQL 服务；不注入 \`TUNNEL_CONFIG\`、\`PG_CONFIG\`、\`RUSTFS_CONFIG\` 或 Pro 凭据。失败诊断只能用单次接收方 RSA 公钥进行 RSA-OAEP-SHA256 + AES-256-GCM 混合加密后上传，Artifact 仅保留 1 天；禁止公开明文失败日志、源码、Manifest 或测试输出。
- \`schema-migrate.yml\` 只接受 Owner 手动 Workflow Dispatch 或 Owner 发起的 \`[schema-migrate]\` Issue；请求必须包含完整 40 位 NooShare SHA。数据库目标严格绑定 \`target_database == confirm_database == PG_CONFIG.pg_db\`，当前 allowlist 仅为 \`nooshare\`。
- Schema Migration 的 `dry_run` 在 GitHub Actions 临时 PostgreSQL 18 上执行完整 migration rehearsal；不启动 stunnel，也不读取真实 DB 密码、TUNNEL_CONFIG 或隧道 PSK。`verify` 仅以 SELECT 核验目标 DB 身份、Warehouse Schema 集合和 Alembic ledger/head 一致性，不设置 live apply gate。验证请求步骤不接触 PG_CONFIG；目标名仅允许 `nooshare`。Live DDL 仅在明确选择 `operation=apply`、`DRY_RUN=false`、`APPLY_LIVE_DDL=true` 时启用，并再次校验 `target_database == confirm_database == PG_CONFIG.pg_db`。
- Live DDL 执行前核验真实数据库名、用户、CREATE 权限与 schema inventory，并要求只有空的 \`public\` schema、0 个非系统 relations；执行后核验持久化 Alembic ledger 与当前源码 heads 一致，所有创建的 schema 必须仍处于 Warehouse 的 DDL 权限范围内。
- Migration rehearsal 结果（含 disposable PostgreSQL schema-only SQL）和 read-only verification 结果只能以单次接收方公钥加密后上传；禁止将 SQL、数据库密码或明文诊断写入公共日志或 Artifact。结果必须记录固定源码 Commit / Tree SHA。
- Warehouse migration ledger 只拥有 \`market\`、\`strategy_lab\`、\`backtest\`、\`tong\`、\`ju\` 的 DDL；本工作流不得扩展到 \`indicators\` 或其他未授权 Schema。真实 DB 初始化不是集成测试，必须走独立 Owner 授权的迁移工作流。
- \`unit\` 记录数据库集成 skip；\`quant-db-integration\` 要求 disposable PostgreSQL 路径；\`full\` 增加 Go vet 和 DB package build。passed、skipped、failed、not_run 必须分列；私有测试失败详情经加密诊断通道读取。

## F. 验证原则

- 修改探针或只读查询程序后必须运行对应测试。
- 数据库迁移前必须完成当前固定 SHA 的离线 SQL 生成和 DDL 范围审查；实际迁移后必须核验持久化 ledger 与源代码 heads。
- 测试报告必须区分实际通过、跳过和真实数据库集成验证。
- 不得将空实现或占位测试描述为已完成的集成测试。
