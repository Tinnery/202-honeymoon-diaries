# AGENTS.md

> **Agent 执行约束。修改前先读此文件。**

---

## A. 修改边界

- 不得擅自修改、删除或重写 `entries/`、`assets/`、`data/`、`research/` 下的创作内容。
- 不得为技术维护清理与当前任务无关的文件。
- 不得新增 `ARCHITECTURE.md`、`OPERATIONS.md`、`DEPLOYMENT.md` 等技术文档。

## B. 脚本与测试入口

| 文件 | 路径 |
|------|------|
| 基础设施探针 | `.github/scripts/pro_infrastructure_probe.py` |
| 探针测试 | `.github/scripts/test_probe.py` |
| RustFS 单对象读取与加密探针 | `.github/scripts/rustfs_object_get.py` |
| RustFS 探针测试 | `.github/scripts/test_rustfs_object_get.py` |
| 探针工作流 | `.github/workflows/pro-infrastructure.yml` |
| 只读查询程序 | `.github/scripts/db_reader.py` |
| 只读查询测试 | `.github/scripts/test_db_reader.py` |
| 请求加密公钥 | `.github/scripts/db_reader_request_public.pem` |
| 扩展仓矩阵开发网关 | `.github/scripts/extended_matrix_dev.py` |
| 扩展仓矩阵开发测试 | `.github/scripts/test_extended_matrix_dev.py` |
| 扩展仓矩阵开发工作流 | `.github/workflows/extended-matrix-dev.yml` |
| NooShare Monorepo CI | `.github/scripts/nooshare_monorepo_ci.py` |
| NooShare Monorepo CI tests | `.github/scripts/test_nooshare_monorepo_ci.py` |
| NooShare Monorepo CI workflow | `.github/workflows/nooshare-monorepo-ci.yml` |

测试执行：

```bash
cd .github/scripts && python -m pytest test_probe.py test_db_reader.py test_rustfs_object_get.py test_extended_matrix_dev.py -v
```

## C. 数据库安全

- PostgreSQL 凭据只能从现有 GitHub Environment Secret `PROPOSAL` 注入，不得硬编码；解密私钥使用独立 Secret `DB_READER_REQUEST_PRIVATE_KEY`。
- 数据库读取复用现有 GitHub Environment Secret `PROPOSAL` 和其中配置的 `ci` 登录角色；不得重复维护 `DB_READER_PROPOSAL` Secret。
- 只读读取路径必须以连接级 `default_transaction_read_only=on` 和每个查询事务的 `SET TRANSACTION READ ONLY` 为执行边界。角色审计仍拒绝 superuser、建库/建角色、Schema/表写入及提权等不适合该读取路径的能力；**单独拥有 Sequence 的 `USAGE` / `UPDATE` 权限不再阻断普通白名单 SELECT**，只作为审计事实保留。查询仍须通过 SQL 构造、对象/列白名单、行数/字节数与超时限制。
- 不得把"只读查询可用"解释为 `ci` 是全局角色级只读账号；Sequence 授权只在非只读事务或写入工作负载下有意义。
- 不得在日志、终端输出、测试报告和提交中泄露凭据、连接信息或业务记录。
- 数据库访问必须设置连接级只读，并在每个事务执行 `SET TRANSACTION READ ONLY`。
- 探针和加密只读查询程序禁止执行 DDL、DML、任意 SQL 或某个写入操作。数据库集成测试只能使用 Workflow 内临时、可丢弃的 PostgreSQL 服务；不得把生产/DEV 的 `PROPOSAL` 凭据注入被检出仓库的测试代码。
- Public 仓库的查询请求必须加密；查询结果必须使用单次请求接收方公钥加密后才能上传 Artifact。
- 从 private Matrix Repo 或 Pro RustFS 读取完整对象时，Artifact 必须只包含接收方公钥加密后的密文与脱敏 Manifest；禁止将明文对象上传到本 Public 仓库的 Actions Artifact。接收方私钥不得进入 Workflow、Secret、日志、Issue、PR 或 Artifact。
- 不得将明文查询结果写入日志、Artifact、Issue、PR 或仓库文件。
- 查询必须限定授权 Schema、已验证字段、最大行数、最大输出大小和 statement timeout。

## D. Extended Matrix Dev Gateway

202 是 Matrix 的**扩展仓**开发执行入口，不是 `workspace.yaml` 成员仓、系统设计权威或长期源码副本。它服务于七仓核心矩阵之外的扩展仓库（如 `nooshare-extraction`、`nooshare-annual-semi`、`nooshare-research` 等）。

与 `101-marriage-proposals` 的分工：
- **101**：服务七仓核心矩阵（Acquisition、Ingestion、Warehouse、Topology、Indicators、Strategy、Backtest）
- **202**：服务七仓之外的扩展仓库

它只按请求锁定的完整 Git Commit SHA 从 Matrix 仓库直接 checkout 源码、测试与 Fixture；不使用 Source Export Bundle，也不以分支名 / 当前 HEAD 代替固定 SHA。

`MATRIX_REPO_READ_TOKEN` 只用于源码获取步骤，授权范围应限于 Matrix 仓库 Contents: Read。检出完成后不得保留 Git 凭据；测试步骤不得获得该 Token、`PROPOSAL` 或 `DB_READER_REQUEST_PRIVATE_KEY`。不得把私有仓库源码上传为 202 公共仓库的 Actions Artifact。

跨仓测试分两类：
- 纯代码 / 本地数据库集成测试：在 GitHub Actions 临时 Runner 和临时 PostgreSQL 服务中执行，测试结束即销毁。
- 需要访问 Pro 数据库的只读任务：继续使用现有加密请求、白名单查询和只读事务；不执行成员仓库代码。
- 对 Pro 数据库的写入型集成测试暂不开放。必须先有明确的隔离测试 Schema / 清理与恢复合同及独立验证；不得把 `PROPOSAL` 暴露给任意仓库测试进程。

Issue 驱动的 Extended Matrix Dev 请求必须由仓库所有者发起，使用严格 JSON Schema，且每个参与仓库提供完整 40 位 Commit SHA。只接受显式 allowlist 内的扩展 Matrix Repo。Fixture、子模块或 LFS 内容若未完整获取，任务必须失败而不是宣称源码完整。

测试执行不接受 Issue 中的任意 Shell 命令；测试 Profile 和命令映射由本仓库版本控制的可信脚本维护。报告必须列明每个 Repo 的 Commit SHA、测试命令、通过/失败/跳过数量和未运行原因。

## E. NooShare Monorepo CI

- This separate trial validates only the selected modules synchronized into private `Tinnery/nooshare`; it is not a Matrix member, design authority, or replacement for the 101 seven-repository Matrix Dev Gateway.
- Requests use `[nooshare-monorepo-ci]` and one fenced JSON object with `schema_version=nooshare.monorepo-ci.request.v1`, `repository=Tinnery/nooshare`, `profile=unit|quant-db-integration|full`, and a full 40-character commit SHA. Only the repository owner can trigger it. Arbitrary commands, branches, and mutable refs are rejected.
- The private source read token is available only to the exact-SHA fetch step; it is not persisted in Git remote configuration and is not passed to tests. Tests receive no `PROPOSAL`, private DB key, or RustFS credentials.
- Execution uses an ephemeral GitHub-hosted runner and disposable PostgreSQL 18 service. Shared DEV/STABLE databases are not used; private source and results are not uploaded as public artifacts.
- Acquisition, Ingestion, and `nooshare_db` retain local dependency locks, build roots, and test entrypoints. This workflow does not claim seven-repository integration parity or transfer implementation write authority.
- `unit` records database integration skips; `quant-db-integration` requires the disposable PostgreSQL path; `full` adds Go vet and DB package build. Passed, skipped, and failed remain separate.

## F. 验证原则

- 修改探针或只读查询程序后必须运行对应测试。
- 测试报告必须区分实际通过、跳过和真实数据库集成验证。
- 不得将空实现或占位测试描述为已完成的集成测试。
