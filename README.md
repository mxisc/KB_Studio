# KB Studio

基于 Go 编写的单二进制中央知识库服务。以纯 Markdown Vault 为唯一真源，内置 SQLite / MySQL 索引、中文检索、可视化知识图谱、Web 管理面板与同端口 MCP Streamable HTTP（`/mcp`）服务。

## 核心特性

- **默认私有与强安全**：默认拒绝匿名访问，管理会话与 MCP 客户端 Token 双轨隔离，支持角色、工具白名单、目录范围、密钥加密与操作审计。
- **Markdown 为唯一真源**：笔记原文以纯 Markdown 保存在 Vault 目录中，数据库索引可随时重建，脱离服务也能用任意编辑器直接管理。
- **单程序轻量部署**：Web 浏览、管理面板、MCP 服务、文件监听、内置守护与 Git 定时快照打包在单个二进制中。
- **双存储与多模式检索**：默认内置 SQLite 零依赖启动，支持后台运行时热切 MySQL；支持关键词、中文全文与可选 OpenAI 兼容 Embedding 向量检索。
- **服务端动态 MCP 规则**：在后台统一维护协作约束与规范，每次 MCP 响应自动附带最新规则。
- **可视化知识图谱**：自动解析 Wiki `[[链接]]` 与 Markdown 内部引用，支持目录聚簇、搜索定位、安全 Markdown 阅读与明暗主题切换。

## 安全机制

- **默认全鉴权**：首页图谱、搜索、目录与笔记接口默认需登录或 Token 认证；仅回环地址允许为本地调试关闭鉴权。
- **双轨凭证隔离**：管理员使用独立账号与 Argon2id 哈希校验（改密即踢掉旧会话，写操作校验 `X-KB-CSRF`）；MCP 客户端使用独立 `kb_...` Bearer Token，二者互不通用。
- **最小权限与防误改**：支持内置与自定义角色，按工具白名单与目录范围严格校验；根目录核心文件默认只读，自动拒绝符号链接与路径穿越；覆盖写强制 `if_match` 版本锁，删除走软删除并可配合 Git 定时快照恢复。
- **密钥加密与脱敏审计**：MySQL 密码、Embedding API Key 与 Git Token 使用 AES-256-GCM 加密存储（独立主密钥 `settings.key`），后台默认掩码显示，查看明文需额外校验、限流并记入审计；日志自动脱敏正文、Token 与密钥。

## 快速开始

### 方式一：下载预编译二进制

前往 [Releases](https://github.com/mxisc/KB_Studio/releases) 下载对应平台发行包，校验 `SHA256SUMS` 后添加执行权限：

```bash
shasum -a 256 -c SHA256SUMS
chmod +x kb-*-linux-amd64
```

### 方式二：源码构建（Go 1.23+）

```bash
git clone https://github.com/mxisc/KB_Studio.git
cd KB_Studio
make build
```

构建产物位于 `./bin/kb`。

### 配置与启动

复制示例配置：

```bash
cp config.example.toml config.toml
```

最小配置示例：

```toml
[server]
addr = "127.0.0.1:8787"
trusted_proxies = ""

[auth]
enabled = true

[storage]
backend = "sqlite"
db_path = "./data/index.db"
lock_path = "./data/vault.lock"

[vault]
path = "./data/vault"
```

启动服务（首次启动可用 `KB_ADMIN_PASSWORD` 指定管理员密码，否则会在控制台打印一次随机密码）：

```bash
KB_ADMIN_PASSWORD='your-strong-password' ./bin/kb serve --config ./config.toml
```

默认入口：

- 知识图谱首页：`http://127.0.0.1:8787/`
- 管理面板：`http://127.0.0.1:8787/admin`
- MCP Streamable HTTP 接口：`http://127.0.0.1:8787/mcp`

## Nginx 反向代理

MCP Streamable HTTP 使用 SSE 流式响应，反向代理需关闭缓冲并适当延长读超时，建议通过 HTTPS 暴露服务：

```nginx
location / {
    proxy_pass http://127.0.0.1:8787;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off;
    proxy_read_timeout 300s;
}
```

## 常用命令

| 命令 | 说明 |
| --- | --- |
| `kb serve` | 启动同端口 Web / MCP、文件监控、定时快照与内置守护 |
| `kb mcp` | 启动主服务并提供 Streamable HTTP（`/mcp`） |
| `kb admin init / passwd` | 初始化或本机重置管理员密码 |
| `kb token create / list / revoke` | 管理 MCP 客户端 Token |
| `kb reindex` | 从 Vault 全量重建索引 |
| `kb reconcile` | 校验并修复索引与 Vault 的漂移 |
| `kb snapshot` | 手动执行一次 Git 快照备份 |
| `kb embed` | 启用 Embedding 后补算向量 |
| `kb version` | 查看当前程序版本 |

## 进阶配置

- **存储切换**：默认使用 SQLite；在管理面板「设置 → 存储」可运行时切换至 MySQL，切换会覆盖目标专用库中的 KB Studio 数据并从 Vault 重建索引。
- **配置中心**：面板保存的配置写入 `data/settings.json`，加密密钥保存在同目录 `settings.key`；备份与迁移时需同时保留两文件。
- **多语言**：内置简体中文与英文，可将自定义 `<语言代码>.json` 放入 `data/locales/`，刷新页面即生效。
- **MCP 接入**：在管理面板「客户端」创建 Token，在「接入信息」一键复制 Streamable HTTP 配置（推荐 `Authorization: Bearer <TOKEN>` 请求头方式）。

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。

内置分词依赖致谢：

- `github.com/tiktoken-go/tokenizer`（MIT License）
- `github.com/dlclark/regexp2`（MIT License）
