import { formatSecretForDisplay } from './totp.mjs'

export function escapeHtml(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

function layout(title, body, { wide = false } = {}) {
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)}</title>
  <style>
    :root {
      --bg: #0d1117;
      --surface: #161b22;
      --border: #30363d;
      --text: #e6edf3;
      --muted: #8b949e;
      --accent: #2f81f7;
      --accent-hover: #388bfd;
      --danger: #f85149;
      --success: #3fb950;
      --warn: #d29922;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
      background: var(--bg);
      color: var(--text);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px 16px;
    }
    .card {
      width: 100%;
      max-width: ${wide ? '920px' : '430px'};
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 28px;
      box-shadow: 0 12px 32px rgba(0,0,0,0.4);
    }
    .brand { font-size: 13px; color: var(--muted); letter-spacing: 0.04em; text-transform: uppercase; margin-bottom: 6px; }
    h1 { margin: 0 0 8px; font-size: 21px; font-weight: 600; }
    h2 { margin: 22px 0 10px; font-size: 16px; font-weight: 600; }
    p.sub { margin: 0 0 20px; color: var(--muted); font-size: 14px; line-height: 1.5; }
    label { display: block; font-size: 13px; color: var(--muted); margin: 14px 0 6px; }
    input, select {
      width: 100%;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
      font-size: 14px;
      outline: none;
    }
    input:focus, select:focus { border-color: var(--accent); }
    .otp-input {
      font-size: 24px;
      letter-spacing: 0.35em;
      text-align: center;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    button, .btn {
      display: inline-block;
      margin-top: 18px;
      width: 100%;
      padding: 10px 14px;
      border-radius: 8px;
      border: 0;
      background: var(--accent);
      color: #fff;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
      text-decoration: none;
      text-align: center;
    }
    button:hover, .btn:hover { background: var(--accent-hover); }
    button.secondary { background: #21262d; border: 1px solid var(--border); color: var(--text); }
    button.danger { background: rgba(248, 81, 73, 0.16); border: 1px solid rgba(248, 81, 73, 0.45); color: #ff7b72; }
    button.sm { width: auto; margin: 0 4px 0 0; padding: 5px 10px; font-size: 12px; }
    .alert {
      padding: 10px 12px;
      border-radius: 8px;
      font-size: 13px;
      line-height: 1.45;
      margin-bottom: 16px;
    }
    .alert.error { background: rgba(248,81,73,0.14); border: 1px solid rgba(248,81,73,0.4); color: #ff7b72; }
    .alert.ok { background: rgba(63,185,80,0.14); border: 1px solid rgba(63,185,80,0.4); color: #56d364; }
    .alert.info { background: rgba(47,129,247,0.14); border: 1px solid rgba(47,129,247,0.4); color: #79c0ff; }
    .qr-box {
      background: #fff;
      border-radius: 10px;
      padding: 14px;
      width: 210px;
      height: 210px;
      margin: 14px auto;
      display: flex;
      align-items: center;
      justify-content: center;
    }
    .qr-box svg { width: 100%; height: 100%; display: block; }
    .code-box {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 13px;
      word-break: break-all;
      user-select: all;
    }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 500;
    }
    .badge.ok { background: rgba(63,185,80,0.16); color: #56d364; }
    .badge.warn { background: rgba(210,153,34,0.16); color: #e3b341; }
    .badge.off { background: rgba(248,81,73,0.16); color: #ff7b72; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 8px; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); vertical-align: middle; }
    th { color: var(--muted); font-weight: 500; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
    @media (max-width: 720px) { .grid { grid-template-columns: 1fr; } }
    .panel { border: 1px solid var(--border); border-radius: 10px; padding: 16px; background: rgba(13,17,23,0.55); }
    .row-actions { display: flex; flex-wrap: wrap; gap: 4px; }
    .topbar { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 12px; }
  </style>
</head>
<body>
  <main class="card">${body}</main>
</body>
</html>`
}

export function renderLoginPage({ issuerName, error, flowToken, subtitle, email = '' }) {
  return layout(
    `登录 · ${issuerName}`,
    `
    <div class="brand">${escapeHtml(issuerName)}</div>
    <h1>登录 Orca 私有服务</h1>
    <p class="sub">${escapeHtml(subtitle || '所有用户均需完成密码验证与动态口令（2FA）二次验证后才能接入。')}</p>
    ${error ? `<div class="alert error">${escapeHtml(error)}</div>` : ''}
    <form method="POST" action="/v1/desktop/auth/authorize/login">
      <input type="hidden" name="flow" value="${escapeHtml(flowToken)}" />
      <label for="email">邮箱</label>
      <input id="email" name="email" type="email" value="${escapeHtml(email)}" autocomplete="username" required autofocus />
      <label for="password">密码</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required />
      <button type="submit">下一步：二次验证（2FA）</button>
    </form>
  `
  )
}

export function renderTotpEnrollPage({ issuerName, email, secretBase32, qrSvg, error, actionPath = '/v1/desktop/auth/authorize/totp' }) {
  return layout(
    `绑定二次验证 · ${issuerName}`,
    `
    <div class="brand">${escapeHtml(issuerName)} · 强制二次验证</div>
    <h1>首次登录请绑定身份验证器</h1>
    <p class="sub">账号 <strong><!--email_off-->${escapeHtml(email)}<!--/email_off--></strong> 尚未绑定 2FA。请使用 Google Authenticator、飞书验证器、1Password 或 Apple 密码扫描下方二维码，然后输入 6 位动态验证码完成绑定。</p>
    ${error ? `<div class="alert error">${escapeHtml(error)}</div>` : ''}
    <div class="qr-box">${qrSvg}</div>
    <label>手动录入密钥（无法扫码时使用）</label>
    <div class="code-box">${escapeHtml(formatSecretForDisplay(secretBase32))}</div>
    <form method="POST" action="${escapeHtml(actionPath)}">
      <label for="code">6 位动态验证码</label>
      <input id="code" class="otp-input" name="code" type="text" inputmode="numeric" pattern="[0-9\\s-]{6,8}" maxlength="8" autocomplete="one-time-code" placeholder="000000" required autofocus />
      <button type="submit">确认绑定并继续</button>
    </form>
  `
  )
}

export function renderTotpVerifyPage({ issuerName, email, error, actionPath = '/v1/desktop/auth/authorize/totp', heading = '输入二次验证码（2FA）' }) {
  return layout(
    `二次验证 · ${issuerName}`,
    `
    <div class="brand">${escapeHtml(issuerName)} · 强制二次验证</div>
    <h1>${escapeHtml(heading)}</h1>
    <p class="sub">账号 <strong><!--email_off-->${escapeHtml(email)}<!--/email_off--></strong>，请打开身份验证器 App，输入当前 6 位动态验证码。</p>
    ${error ? `<div class="alert error">${escapeHtml(error)}</div>` : ''}
    <form method="POST" action="${escapeHtml(actionPath)}">
      <label for="code">6 位动态验证码</label>
      <input id="code" class="otp-input" name="code" type="text" inputmode="numeric" pattern="[0-9\\s-]{6,8}" maxlength="8" autocomplete="one-time-code" placeholder="000000" required autofocus />
      <button type="submit">验证并授权登录</button>
    </form>
  `
  )
}

export function renderHostedCodePage({ issuerName, code, state, error }) {
  return layout(
    `授权码 · ${issuerName}`,
    `
    <div class="brand">${escapeHtml(issuerName)}</div>
    <h1>${error ? '授权失败' : '复制授权码回终端'}</h1>
    ${
      error
        ? `<div class="alert error">${escapeHtml(error)}</div>`
        : `<p class="sub">已通过二次验证。请复制下面的完整回调链接或授权码，粘贴回运行 <code>orca auth login</code> 的终端中。</p>
           <label>授权码（Code）</label>
           <div class="code-box">${escapeHtml(code)}</div>
           ${state ? `<label>State</label><div class="code-box">${escapeHtml(state)}</div>` : ''}`
    }
  `
  )
}

export function renderServerApprovePage({ issuerName, reqRow, user, error, doneMessage }) {
  if (doneMessage) {
    return layout(
      `服务器授权 · ${issuerName}`,
      `
      <div class="brand">${escapeHtml(issuerName)}</div>
      <h1>服务器登录授权</h1>
      <div class="alert ok">${escapeHtml(doneMessage)}</div>
      <p class="sub">可以关闭此页面，回到终端继续操作。</p>
    `
    )
  }
  return layout(
    `确认服务器授权 · ${issuerName}`,
    `
    <div class="brand">${escapeHtml(issuerName)} · 服务器登录确认</div>
    <h1>确认授权这台主机登录？</h1>
    <p class="sub">已通过 2FA 验证的账号：<strong><!--email_off-->${escapeHtml(user.email)}<!--/email_off--></strong></p>
    ${error ? `<div class="alert error">${escapeHtml(error)}</div>` : ''}
    <div class="code-box" style="margin-bottom: 14px;">
      核对码：<strong>${escapeHtml(reqRow.user_code)}</strong><br/>
      主机名：${escapeHtml(reqRow.machine_label)}<br/>
      平台：${escapeHtml(reqRow.machine_platform)}
    </div>
    <form method="POST" action="/v1/server-sign-in/approve">
      <input type="hidden" name="code" value="${escapeHtml(reqRow.user_code)}" />
      <input type="hidden" name="decision" value="approve" />
      <button type="submit">确认授权登录</button>
    </form>
    <form method="POST" action="/v1/server-sign-in/approve">
      <input type="hidden" name="code" value="${escapeHtml(reqRow.user_code)}" />
      <input type="hidden" name="decision" value="deny" />
      <button type="submit" class="danger">拒绝</button>
    </form>
  `
  )
}

export function renderRegisterPage({ issuerName, inviteToken, lockedEmail, defaultName, error, successMessage }) {
  if (successMessage) {
    return layout(
      `注册完成 · ${issuerName}`,
      `
      <div class="brand">${escapeHtml(issuerName)}</div>
      <h1>账号与二次验证已就绪</h1>
      <div class="alert ok">${escapeHtml(successMessage)}</div>
      <p class="sub">现在可以打开 Orca 桌面端点击登录，使用刚才设置的邮箱、密码和 6 位动态码接入私有 Relay。</p>
    `
    )
  }
  return layout(
    `受邀注册 · ${issuerName}`,
    `
    <div class="brand">${escapeHtml(issuerName)}</div>
    <h1>创建团队账号</h1>
    <p class="sub">注册完成后，下一步将强制绑定二次验证（TOTP 身份验证器）。</p>
    ${error ? `<div class="alert error">${escapeHtml(error)}</div>` : ''}
    <form method="POST" action="/register">
      <input type="hidden" name="invite" value="${escapeHtml(inviteToken)}" />
      <label for="email">邮箱</label>
      <input id="email" name="email" type="email" value="${escapeHtml(lockedEmail || '')}" ${lockedEmail ? 'readonly' : ''} required />
      <label for="displayName">昵称 / 姓名</label>
      <input id="displayName" name="displayName" type="text" value="${escapeHtml(defaultName || '')}" required />
      <label for="password">密码（至少 10 位）</label>
      <input id="password" name="password" type="password" minlength="10" autocomplete="new-password" required />
      <button type="submit">创建账号并绑定 2FA</button>
    </form>
  `
  )
}

export function renderAdminLoginPage({ issuerName, error }) {
  return layout(
    `管理员登录 · ${issuerName}`,
    `
    <div class="brand">${escapeHtml(issuerName)} · Admin</div>
    <h1>管理员后台</h1>
    <p class="sub">请输入 <code>.env</code> 中配置的 <code>ORCA_AUTH_ADMIN_TOKEN</code>。</p>
    ${error ? `<div class="alert error">${escapeHtml(error)}</div>` : ''}
    <form method="POST" action="/admin/login">
      <label for="token">Admin Token</label>
      <input id="token" name="token" type="password" required autofocus />
      <button type="submit">进入管理后台</button>
    </form>
  `
  )
}

export function renderAdminDashboard({ issuerName, publicUrl, users, invites, flash, inviteLink }) {
  const userRows = users
    .map(
      (u) => `
      <tr>
        <td><strong>${escapeHtml(u.display_name)}</strong><br/><span style="color:var(--muted)">${escapeHtml(u.email)}</span></td>
        <td>${u.role === 'admin' ? '<span class="badge ok">管理员</span>' : '成员'}</td>
        <td>${u.totp_enabled ? '<span class="badge ok">已启用 2FA</span>' : '<span class="badge warn">待首次绑定</span>'}</td>
        <td>${u.active ? '<span class="badge ok">正常</span>' : '<span class="badge off">已禁用</span>'}</td>
        <td>${Number(u.active_sessions || 0)}</td>
        <td>
          <div class="row-actions">
            <form method="POST" action="/admin/users/reset-2fa" style="margin:0">
              <input type="hidden" name="userId" value="${escapeHtml(u.id)}" />
              <button class="secondary sm" type="submit">重置 2FA</button>
            </form>
            <form method="POST" action="/admin/users/toggle-active" style="margin:0">
              <input type="hidden" name="userId" value="${escapeHtml(u.id)}" />
              <input type="hidden" name="active" value="${u.active ? '0' : '1'}" />
              <button class="${u.active ? 'danger' : 'secondary'} sm" type="submit">${u.active ? '禁用' : '启用'}</button>
            </form>
            <form method="POST" action="/admin/users/revoke-sessions" style="margin:0">
              <input type="hidden" name="userId" value="${escapeHtml(u.id)}" />
              <button class="secondary sm" type="submit">踢下线</button>
            </form>
          </div>
        </td>
      </tr>`
    )
    .join('')

  const inviteRows = invites
    .map(
      (inv) => `
      <tr>
        <td>${escapeHtml(inv.email || '不限邮箱')}</td>
        <td>${escapeHtml(inv.role)}</td>
        <td>${inv.used_at ? '<span class="badge ok">已使用</span>' : inv.expires_at < Date.now() ? '<span class="badge off">已过期</span>' : '<span class="badge warn">待使用</span>'}</td>
        <td>${new Date(inv.expires_at).toISOString().replace('T', ' ').slice(0, 16)} UTC</td>
      </tr>`
    )
    .join('')

  return layout(
    `管理后台 · ${issuerName}`,
    `
    <div class="topbar">
      <div>
        <div class="brand">${escapeHtml(issuerName)} · Admin</div>
        <h1>用户与强制 2FA 管理</h1>
      </div>
      <form method="POST" action="/admin/logout" style="margin:0">
        <button type="submit" class="secondary sm">退出后台</button>
      </form>
    </div>
    <p class="sub">当前服务地址：<code>${escapeHtml(publicUrl)}</code> · 所有账号均强制绑定 TOTP 2FA 后方可接入 Relay。</p>
    ${flash ? `<div class="alert ${flash.type === 'error' ? 'error' : 'ok'}">${escapeHtml(flash.text)}</div>` : ''}
    ${
      inviteLink
        ? `<div class="alert info">
             <div><strong>已生成一次性邀请注册链接（请直接发给同事，页面刷新后不再显示）：</strong></div>
             <div class="code-box" style="margin-top:8px">${escapeHtml(inviteLink)}</div>
           </div>`
        : ''
    }

    <div class="grid">
      <div class="panel">
        <h2 style="margin-top:0">生成邀请注册链接（推荐）</h2>
        <form method="POST" action="/admin/invites/create">
          <label>限定邮箱（可选，留空则不限）</label>
          <input name="email" type="email" placeholder="alice@company.com" />
          <label>默认姓名（可选）</label>
          <input name="displayName" type="text" placeholder="Alice" />
          <label>角色</label>
          <select name="role">
            <option value="member">普通成员</option>
            <option value="admin">管理员</option>
          </select>
          <label>有效期（小时）</label>
          <input name="ttlHours" type="number" min="1" max="720" value="72" />
          <button type="submit">生成一次性邀请链接</button>
        </form>
      </div>
      <div class="panel">
        <h2 style="margin-top:0">直接创建账号</h2>
        <form method="POST" action="/admin/users/create">
          <label>邮箱</label>
          <input name="email" type="email" required placeholder="bob@company.com" />
          <label>姓名</label>
          <input name="displayName" type="text" required placeholder="Bob" />
          <label>初始密码（至少 10 位）</label>
          <input name="password" type="password" minlength="10" required />
          <label>角色</label>
          <select name="role">
            <option value="member">普通成员</option>
            <option value="admin">管理员</option>
          </select>
          <button type="submit">创建用户（首次登录强制绑定 2FA）</button>
        </form>
      </div>
    </div>

    <h2>用户列表（${users.length}）</h2>
    <table>
      <thead>
        <tr>
          <th>用户</th>
          <th>角色</th>
          <th>2FA 状态</th>
          <th>状态</th>
          <th>活跃会话</th>
          <th>操作</th>
        </tr>
      </thead>
      <tbody>
        ${userRows || '<tr><td colspan="6" style="color:var(--muted)">暂无用户</td></tr>'}
      </tbody>
    </table>

    <h2>最近邀请记录</h2>
    <table>
      <thead>
        <tr>
          <th>限定邮箱</th>
          <th>角色</th>
          <th>状态</th>
          <th>过期时间</th>
        </tr>
      </thead>
      <tbody>
        ${inviteRows || '<tr><td colspan="4" style="color:var(--muted)">暂无邀请记录</td></tr>'}
      </tbody>
    </table>
  `,
    { wide: true }
  )
}

export function renderSimpleMessage({ issuerName, title, message, isError = false }) {
  return layout(
    `${title} · ${issuerName}`,
    `
    <div class="brand">${escapeHtml(issuerName)}</div>
    <h1>${escapeHtml(title)}</h1>
    <div class="alert ${isError ? 'error' : 'info'}">${escapeHtml(message)}</div>
  `
  )
}
