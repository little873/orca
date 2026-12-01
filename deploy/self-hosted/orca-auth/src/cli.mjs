import { loadAuthConfig } from './config.mjs'
import { AuthDatabase } from './database.mjs'

const [, , command, ...args] = process.argv

function usage() {
  console.log(`Usage:
  node src/cli.mjs create-user <email> <displayName> <password> [member|admin]
  node src/cli.mjs create-invite [email] [ttlHours]
  node src/cli.mjs list-users
  node src/cli.mjs reset-2fa <email>
  node src/cli.mjs reset-password <email> <newPassword>
  node src/cli.mjs disable-user <email>
  node src/cli.mjs enable-user <email>
  node src/cli.mjs revoke-sessions <email>`)
}

if (!command || command === '--help' || command === '-h') {
  usage()
  process.exit(0)
}

const config = loadAuthConfig()
const db = new AuthDatabase(config.dataDir, { es256PrivateKeyPem: config.es256PrivateKeyPem })

try {
  switch (command) {
    case 'create-user': {
      const [email, displayName, password, role = 'member'] = args
      if (!email || !displayName || !password) {
        throw new Error('Usage: create-user <email> <displayName> <password> [member|admin]')
      }
      const user = db.createUser({ email, displayName, password, role })
      console.log(`Created user ${user.email} (${user.id}, role=${user.role}). Mandatory 2FA will be enrolled on first login.`)
      break
    }
    case 'create-invite': {
      const [email, ttlRaw] = args
      const ttlHours = ttlRaw ? Number(ttlRaw) : 72
      const inv = db.createInvite({ email: email || null, ttlHours })
      console.log(`${config.publicUrl}/register?invite=${encodeURIComponent(inv.token)}`)
      break
    }
    case 'list-users': {
      const users = db.listUsers()
      for (const u of users) {
        console.log(
          `${u.email}\tname=${u.display_name}\trole=${u.role}\tactive=${Boolean(u.active)}\t2fa=${Boolean(u.totp_enabled)}\tsessions=${u.active_sessions}`
        )
      }
      break
    }
    case 'reset-2fa': {
      const [email] = args
      const user = email ? db.getUserByEmail(email) : null
      if (!user) throw new Error('User not found')
      db.resetUserTotp(user.id)
      console.log(`Reset 2FA and revoked all sessions for ${user.email}.`)
      break
    }
    case 'reset-password': {
      const [email, newPassword] = args
      const user = email ? db.getUserByEmail(email) : null
      if (!user || !newPassword) throw new Error('Usage: reset-password <email> <newPassword>')
      db.resetUserPassword(user.id, newPassword)
      console.log(`Updated password and revoked all sessions for ${user.email}.`)
      break
    }
    case 'disable-user': {
      const [email] = args
      const user = email ? db.getUserByEmail(email) : null
      if (!user) throw new Error('User not found')
      db.setUserActive(user.id, false)
      console.log(`Disabled ${user.email} and revoked all sessions.`)
      break
    }
    case 'enable-user': {
      const [email] = args
      const user = email ? db.getUserByEmail(email) : null
      if (!user) throw new Error('User not found')
      db.setUserActive(user.id, true)
      console.log(`Enabled ${user.email}.`)
      break
    }
    case 'revoke-sessions': {
      const [email] = args
      const user = email ? db.getUserByEmail(email) : null
      if (!user) throw new Error('User not found')
      db.revokeAllUserSessions(user.id)
      console.log(`Revoked all sessions for ${user.email}.`)
      break
    }
    default:
      usage()
      process.exitCode = 1
  }
} finally {
  db.close()
}
