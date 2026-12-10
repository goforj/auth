// Exercise the unchanged React starter client in Chromium against two upgraded replicas and one canonical cookie.
const assert = require("node:assert/strict")
const http = require("node:http")
const net = require("node:net")
const { spawn, spawnSync } = require("node:child_process")
const { once } = require("node:events")
const { readFileSync } = require("node:fs")
const { mkdtemp, rm } = require("node:fs/promises")
const os = require("node:os")
const path = require("node:path")
const { randomBytes } = require("node:crypto")
const { setTimeout: delay } = require("node:timers/promises")
const { chromium } = require("playwright")
const ts = require("typescript")

// freePort reserves independent listeners for the two disposable App processes.
async function freePort() {
  const server = net.createServer()
  server.listen(0, "127.0.0.1")
  await once(server, "listening")
  const port = server.address().port
  await new Promise(resolve => server.close(resolve))
  return port
}

// main keeps all generated state and browser data outside the checkout.
async function main() {
  assert.equal(process.argv.length, 5, "usage: node browser-sliding.cjs PROJECT BINARY FRAMEWORK")
  const [project, binary, framework] = process.argv.slice(2).map(value => path.resolve(value))
  const trial = await mkdtemp(path.join(os.tmpdir(), "auth-browser-sliding-"))
  const children = []
  let browser, proxy
  try {
    const password = "Browser-" + randomBytes(24).toString("hex") + "!"
    const env = {
      ...process.env, APP_ENV: "local", API_JWT_SECRET_KEY: randomBytes(32).toString("hex"),
      DB_DRIVER: "sqlite", DB_DSN: "", DB_SQLITE_DATABASE: path.join(trial, "sessions.db"),
      AUTH_BOOTSTRAP_USERNAME: "browser_user", AUTH_BOOTSTRAP_EMAIL: "browser@example.test",
      AUTH_BOOTSTRAP_PASSWORD: password, AUTH_COOKIE_SECURE: "false",
      AUTH_ACCESS_TOKEN_TTL: "20s", AUTH_SESSION_TTL: "5s", AUTH_SESSION_IDLE_TTL: "3s",
    }
    assert.equal(spawnSync(binary, ["migrate"], {cwd: project, env, stdio: "ignore"}).status, 0, "migrations")
    const ports = [await freePort(), await freePort()]
    for (const port of ports) {
      const childEnv = {...env, METRICS_PORT: String(await freePort()), LIGHTHOUSE_ENABLED: "false", LIGHTHOUSE_INSPECT_ENABLED: "false"}
      const child = spawn(binary, ["http:serve", "--host", "127.0.0.1", "--port", String(port)], {cwd: project, env: childEnv, stdio: ["ignore", "pipe", "pipe"]})
      let output = ""
      for (const stream of [child.stdout, child.stderr]) stream.on("data", data => { output = (output + data.toString()).slice(-4000) })
      children.push(child)
      const deadline = Date.now() + 20000
      for (;;) {
        if (child.exitCode !== null) throw new Error("App exited during startup: " + output)
        if ((await fetch(`http://127.0.0.1:${port}/-/health`).catch(() => null))?.ok) break
        assert.ok(Date.now() < deadline, "App startup timed out")
        await delay(100)
      }
    }
    let cursor = 0, holdProtected = false, heldProtected, releaseProtected
    let holdExplicit = false, explicitRequests = []
    const minted = new Set()
    const usedReplicas = new Set()
    let proxyFailure
    function forward(req, res, replica) {
      usedReplicas.add(replica)
      const upstream = http.request({host: "127.0.0.1", port: ports[replica], method: req.method, path: req.url, headers: req.headers}, response => {
        for (const header of response.headers["set-cookie"] || []) {
          if (header.startsWith("auth_refresh=") && !header.startsWith("auth_refresh=;")) {
            const value = header.split(";", 1)[0].slice("auth_refresh=".length)
            if (minted.has(value)) {
              proxyFailure = new Error("a response re-emitted an earlier refresh credential")
              response.resume()
              res.destroy(proxyFailure)
              return
            }
            minted.add(value)
          }
        }
        res.writeHead(response.statusCode, response.headers)
        response.pipe(res)
      })
      upstream.on("error", error => res.destroy(error))
      req.pipe(upstream)
    }
    proxy = http.createServer((req, res) => {
      if (holdProtected && req.url === "/api/v1/auth/me") {
        holdProtected = false
        releaseProtected = () => forward(req, res, 1)
        heldProtected()
        return
      }
      if (holdExplicit && req.url === "/api/v1/auth/refresh") {
        explicitRequests.push([req, res])
        if (explicitRequests.length === 2) {
          holdExplicit = false
          explicitRequests.forEach(([request, response], index) => forward(request, response, index))
          explicitRequests = []
        }
        return
      }
      forward(req, res, req.url === "/api/v1/auth/refresh" ? 0 : cursor++ % 2)
    })
    proxy.listen(0, "127.0.0.1")
    await once(proxy, "listening")
    browser = await chromium.launch({headless: true, executablePath: process.env.CHROMIUM_PATH})
    const context = await browser.newContext()
    const page = await context.newPage()
    await page.goto(`http://127.0.0.1:${proxy.address().port}/-/health`)
    const starter = readFileSync(path.join(framework, "templates/starter-kits/react/frontend/src/lib/auth.ts"), "utf8")
    assert.ok(!starter.includes("/auth/refresh"), "fixture unexpectedly acquired explicit refresh behavior")
    const source = ts.transpileModule(starter, {compilerOptions: {target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022}}).outputText
    const moduleURL = "data:text/javascript;base64," + Buffer.from(source).toString("base64")
    await page.evaluate(async url => { window.oldStarter = await import(url) }, moduleURL)
    await page.evaluate(async password => { await window.oldStarter.login("browser_user", password, false) }, password)
    const refresh = async () => (await context.cookies()).find(cookie => cookie.name === "auth_refresh")
    const original = await refresh()
    assert.ok(original?.httpOnly, "missing canonical HttpOnly refresh cookie")
    const deadline = Date.now() + 8000
    while (Date.now() < deadline) {
      const users = await page.evaluate(() => Promise.all(Array.from({length: 4}, () => window.oldStarter.currentUser())))
      assert.ok(users.every(user => user?.username === "browser_user"), proxyFailure?.message || "old starter lost its session during a replica burst")
      await delay(200)
    }
    assert.ok(Date.now() / 1000 > original.expires, "browser never crossed original refresh expiry")
    const slid = await refresh()
    assert.ok(slid && slid.value !== original.value && slid.expires > original.expires, "browser refresh lifetime stayed frozen")
    assert.equal((await context.cookies()).filter(cookie => cookie.name.startsWith("auth_refresh")).length, 1, "multiple refresh cookies were introduced")

    // Hold an expired-access request carrying the old cookie, then rotate on replica zero before replica one receives it.
    await context.clearCookies({name: "auth_access"})
    const held = new Promise(resolve => { heldProtected = resolve })
    holdProtected = true
    const delayed = page.evaluate(() => window.oldStarter.currentUser())
    await held
    const explicitStatus = await page.evaluate(async () => (await fetch("/api/v1/auth/refresh", {method: "POST", credentials: "include"})).status)
    assert.equal(explicitStatus, 200, "explicit rotation")
    const successor = await refresh()
    releaseProtected()
    assert.equal((await delayed)?.username, "browser_user", "other replica could not recover the committed predecessor")
    assert.equal((await refresh()).value, successor.value, "delayed predecessor response overwrote the successor")
    holdExplicit = true
    const attempts = await page.evaluate(() => Promise.all([0, 1].map(async () => (await fetch("/api/v1/auth/refresh", {method: "POST", credentials: "include"})).status)))
    assert.deepEqual(attempts.sort(), [200, 401], "explicit refresh must have one winner across replicas")
    assert.equal((await page.evaluate(() => window.oldStarter.currentUser()))?.username, "browser_user", "losing explicit response damaged the canonical cookie")
    assert.equal(usedReplicas.size, 2, "both replicas were not exercised")
    console.log("Passed unchanged React starter activity beyond original browser expiry, two-replica bursts, committed predecessor recovery, delayed response safety, and strict explicit rotation.")
  } finally {
    if (browser) await browser.close()
    if (proxy) await new Promise(resolve => proxy.close(resolve))
    for (const child of children) {
      if (child.exitCode !== null) continue
      const exited = once(child, "exit")
      child.kill("SIGTERM")
      const timer = setTimeout(() => child.kill("SIGKILL"), 5000)
      try { await exited } finally { clearTimeout(timer) }
    }
    await rm(trial, {recursive: true, force: true})
  }
}
main().catch(error => { console.error(error.message); process.exitCode = 1 })
