import { loadConnectorConfig } from './config.mjs'
import { ConnectorDatabase } from './database.mjs'
import { JwksJwtVerifier } from './jwks-verifier.mjs'
import { createConnectorServer } from './server.mjs'

const config = loadConnectorConfig()
const db = new ConnectorDatabase(config.dataDir, {
  publicUrl: config.publicUrl,
  keyOverlapMs: config.keyOverlapMs,
  callRetentionMs: config.callRetentionMs
})
const verifier = new JwksJwtVerifier({
  jwksUrl: config.jwksUrl,
  issuer: config.authIssuer,
  audience: config.authAudience
})

const server = createConnectorServer({ config, db, verifier })

server.listen(config.port, config.host, () => {
  console.log(
    `[orca-connector] listening on http://${config.host}:${config.port} (public=${config.publicUrl}, jwks=${config.jwksUrl}, mode=webhook-only)`
  )
})

function shutdown(signal) {
  console.log(`[orca-connector] received ${signal}, shutting down`)
  server.releaseWaiters()
  server.close(() => {
    db.close()
    process.exit(0)
  })
  server.closeIdleConnections()
}

process.on('SIGINT', () => shutdown('SIGINT'))
process.on('SIGTERM', () => shutdown('SIGTERM'))
