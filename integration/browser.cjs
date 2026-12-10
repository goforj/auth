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
    // Apply the Project's forward migrations while the old process is stopped.
    assert.equal(spawnSync(upgraded, ["migrate"], {cwd: project, env, stdio: "ignore"}).status, 0, "adopted migrations")
    const otherPort = await freePort()
    await serve(upgraded, project, env, port, async base => {
      await serve(upgraded, project, env, otherPort, async otherBase => {
        await context.clearCookies()
        await context.addCookies(original.filter(cookie => cookie.name === "auth_access"))
        assert.equal(await request(page, "GET", "/api/v1/auth/me"), 200, "upgraded access")
        const peer = await browser.newContext()
        try {
          const otherPage = await peer.newPage()
          await otherPage.goto(otherBase + "/-/health")
          const clients = [context, peer]
          const tabs = [page, otherPage]
          const oldRefresh = original.filter(cookie => cookie.name === "auth_refresh")
          for (const client of clients) {
            await client.clearCookies()
            await client.addCookies(oldRefresh)
          }
          const attempts = await Promise.all(tabs.map(tab => request(tab, "POST", "/api/v1/auth/refresh")))
          assert.deepEqual([...attempts].sort(), [200, 401], "one process must win rotation")
          const winner = attempts.indexOf(200)
          const other = 1 - winner
          const rotated = await clients[winner].cookies()
          const value = cookies => cookies.find(cookie => cookie.name === "auth_refresh")?.value
          assert.ok(value(rotated) && value(rotated) !== value(original), "refresh did not rotate")
          assert.equal(await request(tabs[other], "POST", "/api/v1/auth/refresh"), 401, "old refresh accepted")
          // Warm the other instance with a valid credential before revoking on the winner.
          await clients[other].addCookies(rotated)
          assert.equal(await request(tabs[other], "GET", "/api/v1/auth/me"), 200, "peer did not recognize session")
          assert.equal(await request(tabs[winner], "POST", "/api/v1/auth/logout"), 200, "logout")
          assert.equal(await request(tabs[other], "GET", "/api/v1/auth/me"), 401, "peer accepted revoked session")
        } finally { await peer.close() }
      })
    })
    console.log("Passed Chromium login, binary upgrade, access, two-instance refresh rotation and cross-instance revocation.")
  } finally {
    if (browser) await browser.close()
    await rm(dir, {recursive: true, force: true})
  }
}
main().catch(err => { console.error(err.message); process.exitCode = 1 })
