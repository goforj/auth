// Sign in through each generated starter's visible form using an isolated local database.
const assert = require("node:assert/strict")
const {spawn, spawnSync} = require("node:child_process")
const {randomBytes} = require("node:crypto")
const {once} = require("node:events")
const {mkdtemp, rm} = require("node:fs/promises")
const net = require("node:net")
const os = require("node:os")
const path = require("node:path")
const {setTimeout: delay} = require("node:timers/promises")
const {chromium} = require("playwright")

async function port() {
  const socket = net.createServer()
  socket.listen(0, "127.0.0.1")
  await once(socket, "listening")
  const selected = socket.address().port
  await new Promise(resolve => socket.close(resolve))
  return selected
}

async function run() {
  const project = path.resolve(process.argv[2])
  const trial = await mkdtemp(path.join(os.tmpdir(), "auth-starter-login-"))
  const browser = await chromium.launch({executablePath: process.env.CHROMIUM_PATH, headless: true})
  try {
    const password = "Test-1!" + randomBytes(16).toString("hex")
    const account = "reader@example.test"
    const env = {...process.env, APP_ENV: "local", DB_DRIVER: "sqlite", DB_DSN: "",
      DB_SQLITE_DATABASE: path.join(trial, "shared.db"), STAFF_DB_SQLITE_DATABASE: path.join(trial, "staff.db"),
      API_JWT_SECRET_KEY: randomBytes(32).toString("hex"), AUTH_COOKIE_SECURE: "false",
      AUTH_BOOTSTRAP_USERNAME: "reader", AUTH_BOOTSTRAP_EMAIL: account, AUTH_BOOTSTRAP_PASSWORD: password,
      LIGHTHOUSE_ENABLED: "false", LIGHTHOUSE_INSPECT_ENABLED: "false"}
    for (const name of ["app", "customer", "staff"]) {
      const binary = path.join(project, "bin", name)
      if (name !== "customer") {
        assert.equal(spawnSync(binary, ["migrate"], {cwd:project, env, stdio:"ignore"}).status, 0, name + " migrations")
      }
      const listener = await port()
      const base = "http://127.0.0.1:" + listener
      const service = spawn(binary, ["http:serve","--host","127.0.0.1","--port",String(listener)], {
        cwd:project, env:{...env, METRICS_PORT:String(await port())}, stdio:"ignore",
      })
      const stopped = once(service, "exit")
      const ctx = await browser.newContext()
      try {
        for (let attempt = 0;; attempt++) {
          if (service.exitCode !== null || attempt > 200) throw Error(name + " startup failed")
          if ((await fetch(base + "/-/health").catch(() => null))?.ok) break
          await delay(100)
        }
        const page = await ctx.newPage()
        await page.goto(base + "/login")
        await page.locator('#login-username, input[autocomplete="username"]').first().fill(account)
        await page.locator('form input[type="password"]').first().fill(password)
        await page.getByRole("button", {name: /^(sign in|log in)$/i}).click()
        await page.waitForURL(url => url.pathname !== "/login", {timeout:15000})
        const cookies = await ctx.cookies(base)
        assert.ok(cookies.find(c => c.name === "auth_access" && c.httpOnly), name + " missing access cookie")
        assert.ok(cookies.find(c => c.name === "auth_refresh" && c.httpOnly), name + " missing refresh cookie")
        if (name !== "staff") {
          const response = await ctx.request.get(base + "/api/v1/auth/me")
          assert.equal(response.status(), 200, name + " profile status")
          assert.equal((await response.json()).user.email, account, name + " signed-in profile")
        } else {
          await page.reload()
          assert.notEqual(new URL(page.url()).pathname, "/login", "server-rendered session was lost")
        }
        console.log(name + " starter signed in through the browser")
      } catch (error) {
        throw new Error(name + " starter: " + error.message)
      } finally {
        await ctx.close()
        service.kill("SIGTERM")
        const timer = setTimeout(() => service.kill("SIGKILL"),5000)
        try {await stopped} finally {clearTimeout(timer)}
      }
    }
  } finally {
    await browser.close()
    await rm(trial,{recursive:true,force:true})
  }
}
run().catch(error => {console.error(error.message);process.exitCode=1})
