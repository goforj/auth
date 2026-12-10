// Run against two binaries built from the same disposable SQLite Project.
const assert = require("node:assert/strict")
const { spawn, spawnSync } = require("node:child_process")
const { once } = require("node:events")
const { mkdtemp, rm } = require("node:fs/promises")
const net = require("node:net")
const os = require("node:os")
const path = require("node:path")
const { randomBytes } = require("node:crypto")
const { setTimeout: delay } = require("node:timers/promises")
const { chromium } = require("playwright")

async function freePort() {
  const probe = net.createServer()
  probe.listen(0, "127.0.0.1")
  await once(probe, "listening")
  const { port } = probe.address()
  await new Promise((resolve, reject) => probe.close(err => err ? reject(err) : resolve()))
  return port
}

async function serve(binary, cwd, env, port, visit) {
  const app = spawn(binary, ["http:serve", "--host", "127.0.0.1", "--port", String(port)], {
    cwd, env, stdio: "ignore",
  })
  const exit = once(app, "exit")
  const base = "http://127.0.0.1:" + port
  try {
    const deadline = Date.now() + 20000
    for (;;) {
      if (app.exitCode !== null || app.signalCode !== null) throw new Error("App exited during startup")
      const response = await fetch(base + "/-/health").catch(() => null)
      if (response?.ok) break
      if (Date.now() > deadline) throw new Error("App startup timed out")
      await delay(100)
    }
    await visit(base)
  } finally {
    app.kill("SIGTERM")
    const timeout = setTimeout(() => app.kill("SIGKILL"), 5000)
    try { await exit } finally { clearTimeout(timeout) }
  }
}

function request(page, method, endpoint, data) {
  return page.evaluate(async ({ method, endpoint, data }) => {
    const response = await fetch(endpoint, {
      method, headers: data && {"Content-Type": "application/json"},
      body: data && JSON.stringify(data), cache: "no-store",
    })
    return response.status
  }, { method, endpoint, data })
}

async function main() {
  if (process.argv.length !== 5) throw new Error("usage: node browser.cjs PROJECT LEGACY_BINARY UPGRADED_BINARY")
  const [project, legacy, upgraded] = process.argv.slice(2).map(value => path.resolve(value))
  const dir = await mkdtemp(path.join(os.tmpdir(), "auth-browser-"))
  let browser
  try {
    const password = randomBytes(32).toString("hex")
    const env = {
      ...process.env, APP_ENV: "local", API_JWT_SECRET_KEY: randomBytes(32).toString("hex"),
      DB_DRIVER: "sqlite", DB_DSN: "", DB_SQLITE_DATABASE: path.join(dir, "upgrade.db"),
      AUTH_BOOTSTRAP_USERNAME: "upgrade_user", AUTH_BOOTSTRAP_EMAIL: "upgrade@example.test",
      AUTH_BOOTSTRAP_PASSWORD: password, AUTH_COOKIE_SECURE: "false",
    }
    const migration = spawnSync(legacy, ["migrate"], {cwd: project, env, stdio: "ignore"})
    assert.equal(migration.status, 0, "legacy migrations")
    browser = await chromium.launch({headless: true, executablePath: process.env.CHROMIUM_PATH})
    const context = await browser.newContext()
    const page = await context.newPage()
    const port = await freePort()
    let original
    await serve(legacy, project, env, port, async base => {
      await page.goto(base + "/-/health")
      assert.equal(await request(page, "POST", "/api/v1/auth/login", {login:"upgrade_user", password}), 200, "legacy login")
      original = await context.cookies()
      for (const name of ["auth_access", "auth_refresh"]) {
        assert.ok(original.some(cookie => cookie.name === name && cookie.httpOnly), "missing HttpOnly cookie " + name)
      }
    })
    await serve(upgraded, project, env, port, async base => {
      // An access-only browser proves this request did not recover through a refresh cookie.
      await context.clearCookies()
      await context.addCookies(original.filter(cookie => cookie.name === "auth_access"))
      assert.equal(await request(page, "GET", "/api/v1/auth/me"), 200, "upgraded access")
      await context.clearCookies()
      await context.addCookies(original.filter(cookie => cookie.name === "auth_refresh"))
      assert.equal(await request(page, "POST", "/api/v1/auth/refresh"), 200, "upgraded refresh")
      const rotated = await context.cookies()
      const value = cookies => cookies.find(cookie => cookie.name === "auth_refresh")?.value
      assert.ok(value(rotated) && value(rotated) !== value(original), "refresh did not rotate")
      const stale = await browser.newContext()
      try {
        await stale.addCookies(original.filter(cookie => cookie.name === "auth_refresh"))
        const tab = await stale.newPage()
        await tab.goto(base + "/-/health")
        assert.equal(await request(tab, "POST", "/api/v1/auth/refresh"), 401, "rotated refresh accepted")
      } finally { await stale.close() }
      assert.equal(await request(page, "POST", "/api/v1/auth/logout"), 200, "logout")
      await context.addCookies(rotated)
      assert.equal(await request(page, "GET", "/api/v1/auth/me"), 401, "revoked session accepted")
    })
    console.log("Passed Chromium login, binary upgrade, access, refresh rotation, logout and revocation.")
  } finally {
    if (browser) await browser.close()
    await rm(dir, {recursive: true, force: true})
  }
}
main().catch(err => { console.error(err.message); process.exitCode = 1 })
