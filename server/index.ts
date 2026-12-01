import { mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import express from 'express'
import { createApp } from './app.js'
import { defaults } from '../shared/fingerprint.js'

const port = Number(process.env.PORT ?? 3000)
const dbPath = process.env.DB_PATH ?? 'data/demo.sqlite'
const secure = process.env.NODE_ENV === 'production'
if (secure && !process.env.APP_ORIGIN) throw new Error('请配置 HTTPS APP_ORIGIN')
mkdirSync(dirname(dbPath), { recursive: true })
const { app } = createApp({
  dbPath, secure,
  origin: process.env.APP_ORIGIN ?? 'http://localhost:5173',
  policy: {
    allow: Number(process.env.FP_ALLOW ?? defaults.allow),
    deny: Number(process.env.FP_DENY ?? defaults.deny),
    coverage: Number(process.env.FP_COVERAGE ?? defaults.coverage),
  },
})
const web = resolve('dist/web')
app.use(express.static(web))
app.get('/{*path}', (_req, res) => { res.sendFile(resolve(web, 'index.html')) })
app.listen(port, '0.0.0.0', () => { console.log(`Device binding API listening on ${port}`) })
