# Orca 私有化 Relay + 强制二次验证（2FA）部署指南

本目录提供一套轻量、单域名即可运行的 Orca 私有化部署方案，包含：

- **`orca-relay`**：开源 Orca Relay 中转服务（`combined` 单进程模式 + SQLite，无需额外数据库），负责让手机 App 在无 VPN/Tailscale 下通过端到端加密通道连接内网/个人电脑上的 Orca。
- **`orca-auth`**：极轻量自建认证服务（Node.js 24 + SQLite，常驻内存约 50~80 MB），实现 Orca `/v1/desktop/auth/*`、ES256 Relay JWT 签发与 JWKS，并**强制所有用户启用 TOTP 二次验证（2FA）**（支持 Google Authenticator / 飞书验证器 / 1Password / Apple 密码）。
- **`caddy`**：单域名路径分流与自动 HTTPS（也可切换为纯 HTTP 挂在现有 Nginx/Caddy 之后）。

整体内存占用约 **150 ~ 300 MB**，适合直接托管在 2C4G 或 2C3.5G 云主机上。

---

## 1. 服务器一键部署（给运维同学）

### 前置条件
1. 准备 1 个解析到本服务器的域名（例如 `orca.example.com`）。
   > Orca Relay 与桌面端强制要求非本机环境必须使用 `https://`。
2. 服务器已安装 Docker 与 Docker Compose v2。
3. 镜像已通过 GitHub Actions 发布到 GHCR：
   - `ghcr.io/little873/orca-auth:latest`
   - `ghcr.io/little873/orca-relay:latest`
   > 如仓库或 Package 设为私有，先执行 `docker login ghcr.io`。

### 部署步骤

```bash
mkdir -p /opt/orca-self-hosted && cd /opt/orca-self-hosted

# 从仓库获取 compose、Caddyfile 与环境变量模板（或直接拷贝 deploy/self-hosted/ 下这三个文件）
curl -fsSLO https://raw.githubusercontent.com/little873/orca/main/deploy/self-hosted/docker-compose.yml
curl -fsSLO https://raw.githubusercontent.com/little873/orca/main/deploy/self-hosted/Caddyfile
curl -fsSLO https://raw.githubusercontent.com/little873/orca/main/deploy/self-hosted/.env.example

cp .env.example .env
```

编辑 `.env`（至少替换域名和 3 个随机密钥，可用 `openssl rand -hex 32` 生成）：

- `ORCA_PUBLIC_URL=https://orca.你的域名`
- `CADDY_SITE_ADDRESS=orca.你的域名`（若宿主机已有 Nginx 占用了 80/443，按 `.env.example` 中的**模式 B** 修改）
- `ORCA_RELAY_ASSIGNMENT_SIGNING_KEY`（≥ 32 字符）
- `ORCA_AUTH_COOKIE_SECRET`（≥ 32 字符）
- `ORCA_AUTH_ADMIN_TOKEN`（≥ 24 字符，用于登录管理后台）

启动服务：

```bash
docker compose pull
docker compose up -d
```

验证健康状态：

```bash
curl -fsS https://orca.你的域名/health
curl -fsS https://orca.你的域名/ready
curl -fsS https://orca.你的域名/auth/health
curl -fsS https://orca.你的域名/.well-known/jwks.json
```

### 如果宿主机已有 Nginx（模式 B 参考配置）

`.env` 中设置 `CADDY_SITE_ADDRESS=:80`、`ORCA_HTTP_BIND=127.0.0.1:18080:80` 后，在宿主机 Nginx 里配置：

```nginx
server {
    listen 443 ssl http2;
    server_name orca.example.com;

    ssl_certificate     /path/to/fullchain.pem;
    ssl_certificate_key /path/to/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:18080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

---

## 2. 用户管理与强制二次验证（2FA）

### 方式一：Web 管理后台（推荐）
打开 `https://orca.你的域名/admin`，输入 `.env` 中的 `ORCA_AUTH_ADMIN_TOKEN` 登录：
- **生成一次性邀请链接**：发给同事，同事打开链接设置密码后，系统立即引导扫码绑定 2FA。
- **直接创建账号**：创建后，同事首次在 Orca 登录时会强制弹出二维码要求先绑定 2FA，**未绑定或未通过 2FA 绝不签发 Token**。
- **换手机 / 离职处置**：支持一键「重置 2FA」「禁用账号」「踢下线」，会立即吊销现有会话并阻止 Relay Token 续期。

### 方式二：命令行运维
```bash
# 生成邀请注册链接
docker compose exec orca-auth node src/cli.mjs create-invite alice@company.com 72

# 直接创建账号
docker compose exec orca-auth node src/cli.mjs create-user bob@company.com "Bob" "StrongPass123!"

# 查看所有用户与 2FA 状态
docker compose exec orca-auth node src/cli.mjs list-users

# 重置某人 2FA / 禁用账号
docker compose exec orca-auth node src/cli.mjs reset-2fa alice@company.com
docker compose exec orca-auth node src/cli.mjs disable-user bob@company.com
```

---

## 3. 团队成员如何使用（桌面端 & 手机 App 均免重打包）

### 桌面端（官方原版即可）
直接安装官方 Orca 桌面端，使用 `scripts/` 里的脚本（或等价环境变量）启动即可指向私有服务：

- **macOS**：
  ```bash
  ./scripts/launch-orca-macos.sh https://orca.你的域名
  ```
- **Linux**：
  ```bash
  ./scripts/launch-orca-linux.sh https://orca.你的域名
  ```
- **Windows (PowerShell)**：
  ```powershell
  .\scripts\launch-orca-windows.ps1 -Url https://orca.你的域名
  ```

启动后在 Orca 中点击登录 → 浏览器打开 `https://orca.你的域名` → 输入邮箱密码 → 输入 6 位 TOTP 动态码（首次登录扫码绑定）→ 自动回调登录完成。

### 手机 App（官方商店原版即可）
1. 在 App Store / Google Play 安装官方 Orca Mobile App。
2. 在已登录私有服务的电脑 Orca 中打开手机配对二维码（或执行 `orca pair --mobile --relay`）。
3. 手机扫码后会自动读取自建 Relay 域名并建立端到端加密连接。

> 说明：脚本默认设置了 `ORCA_MOBILE_PUSH_MODE=disabled` 以避免数据经过官方推送网关；登录操作请在电脑端浏览器完成（官方手机 App 内置了官方登录域名白名单）。

---

## 4. 升级与备份

```bash
# 升级到最新镜像
docker compose pull && docker compose up -d

# 数据卷说明
# - orca-auth-data (/data/auth/auth.sqlite)：用户、2FA 密钥、ES256 签发密钥
# - orca-relay-data (/data/relay)：Relay 主机分配与设备凭证状态
```
