import { loadAuthConfig } from './config.mjs'
import { AuthDatabase } from './database.mjs'
import { createAuthServer } from './server.mjs'

const config = loadAuthConfig()
const db = new AuthDatabase(config.dataDir, { es256PrivateKeyPem: config.es256PrivateKeyPem })

if (config.bootstrapAdminEmail && config.bootstrapAdminPassword) {
  const existing = db.getUserByEmail(config.bootstrapAdminEmail)
  if (!existing) {
    db.createUser({
      email: config.bootstrapAdminEmail,
      displayName: config.bootstrapAdminName,
      password: config.bootstrapAdminPassword,
      role: 'admin'
    })
    console.log(
      `[orca-auth] Bootstrapped initial admin ${config.bootstrapAdminEmail} (mandatory 2FA will be enrolled on first sign-in)`
    )
  }
}

const server = createAuthServer({ config, db })

server.listen(config.port, config.host, () => {
  console.log(
    `[orca-auth] listening on http://${config.host}:${config.port} (public=${config.publicUrl}, kid=${db.activeKey.kid}, mandatory2fa=true)`
  )
})

function shutdown(signal) {
  console.log(`[orca-auth] received ${signal}, shutting down`)
  server.close(() => {
    db.close()
    process.exit(0)
  })
}

process.on('SIGINT', () => shutdown('SIGINT'))
process.on('SIGTERM', () => shutdown('SIGTERM'))
