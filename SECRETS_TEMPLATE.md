# GitHub Secrets 配置模板

> **安全提示**：本文档仅记录 Secret 的结构和字段说明，**不包含实际值**。实际值存储在 GitHub Environment `dev-infrastructure` 的 Secrets 中。

## Secret 清单

| Secret 名称 | 用途 | 被哪些 Workflow 引用 |
|------------|------|---------------------|
| `TUNNEL_CONFIG` | stunnel 隧道配置（中继主机 IP + PSK） | db-read, pro-infrastructure, schema-migrate |
| `PG_CONFIG` | PostgreSQL 配置（用户、数据库名、密码） | db-read, pro-infrastructure, schema-migrate |
| `RUSTFS_CONFIG` | RustFS 配置（access_key、secret_key、bucket、endpoint） | pro-infrastructure |
| `DB_READER_REQUEST_PRIVATE_KEY` | 解密只读查询请求的 RSA 私钥 | db-read |
| `MATRIX_REPO_READ_TOKEN` | 从私有 Matrix 仓库检出源码的 GitHub Token | extended-matrix-dev, nooshare-monorepo-ci, schema-migrate |

> **历史**: `PROPOSAL` Secret 已于 2026-12-26 废弃并删除。其字段已拆分至 `TUNNEL_CONFIG`、`PG_CONFIG`、`RUSTFS_CONFIG` 三个独立 Secret。

## JSON 结构模板

### TUNNEL_CONFIG（隧道配置）

```json
{
  "stunnel_host": "88.151.32.6",
  "stunnel_psk": "k-ci:<hex-key>"
}
```

**字段说明**：
- `stunnel_host`: CI 中继主机 IP
- `stunnel_psk`: CI 专用 PSK

### PG_CONFIG（数据库配置）

```json
{
  "pg_db": "nooshare",
  "pg_user": "nooshare",
  "pg_password": "<password>"
}
```

**字段说明**：
- `pg_db`: PostgreSQL 数据库名
- `pg_user`: PostgreSQL 用户名
- `pg_password`: PostgreSQL 用户密码

### RUSTFS_CONFIG（对象存储配置）

```json
{
  "rustfs_access_key": "<access-key>",
  "rustfs_secret_key": "<secret-key>",
  "rustfs_bucket": "annual-semi",
  "rustfs_endpoint": "http://127.0.0.1:9860"
}
```

**字段说明**：
- `rustfs_access_key`: RustFS Access Key
- `rustfs_secret_key`: RustFS Secret Key
- `rustfs_bucket`: RustFS 目标 bucket
- `rustfs_endpoint`: RustFS 端点地址（通过 stunnel 隧道访问，故为 127.0.0.1）

### DB_READER_REQUEST_PRIVATE_KEY

RSA 私钥（PEM 格式），用于解密只读查询请求。

**生成方式**：
```bash
openssl genrsa -out private.pem 2048
# 对应的公钥：db_reader_request_public.pem（已提交到仓库）
```

### MATRIX_REPO_READ_TOKEN

GitHub Personal Access Token，权限要求：
- `repo` (Full control of private repositories)
- 或至少 `contents: read` 用于检出私有仓库源码

## 凭据归属

| 凭据类型 | 真源位置 | 备注 |
|---------|---------|------|
| PostgreSQL 密码 | pro 主机 `~/.local/etc/postgresql/sheeta-pg` | 凭据文件权限 600 |
| RustFS 凭据 | pro 主机 `~/.local/etc/supervisor/conf.d/rustfs.conf` | 通过 environment 注入 |
| stunnel PSK (k-ci) | mini 主机 `/etc/stunnel/k-ci` | 权限 600 root:root |
| frp auth.token | pro 主机 `~/.local/etc/frp/frpc.toml` | 64 hex ≈ 252-bit |

## 安全约束

1. **不得**将 Secret 的实际值写入 Git 文件、日志、Artifact 或 Issue
2. **不得**在终端输出或测试报告中泄露凭据
3. **不得**将 `DB_READER_REQUEST_PRIVATE_KEY` 提供给迁移或测试脚本
4. **不得**将 `MATRIX_REPO_READ_TOKEN` 注入被检出仓库的测试代码
5. 轮换凭据后必须同步更新 GitHub Secret 并重新运行 Workflow 验证

## 相关文档

- [AGENTS.md](AGENTS.md) §C 数据库安全
- [workenv/operations/hosts/pro/credentials.md](../workenv/operations/hosts/pro/credentials.md) 凭据清单
- [workenv/operations/shared/frp-tunnel.md](../workenv/operations/shared/frp-tunnel.md) 穿透拓扑
