// Run against the generated offline TLS fixture. Only proof-presence summaries leave the browser process.
const assert = require('node:assert/strict')
const {chromium} = require('playwright')
const {createHash} = require('node:crypto')

async function main() {
  const [app, provider] = process.argv.slice(2)
  if (!app || !provider) throw new Error('fixture URLs required')
  const browser = await chromium.launch({headless:true, executablePath:process.env.CHROMIUM_PATH})
  let checks = 0
  try {
    const context = await browser.newContext({ignoreHTTPSErrors:true})
    const page = await context.newPage()
    const result = async () => (await context.request.get(app + '/__browser/results')).json()
    const reset = async () => { await context.request.post(app + '/__browser/reset') }
    const login = async (who) => {
      const response = await context.request.post(app + '/api/v1/auth/login', {data:{login:who,password:'Secret-pass'}})
      assert.ok(response.status() === 200, 'fixture local login')
    }
    let flowBinding
    const start = async (link) => {
      await page.goto(app + '/api/v1/auth/oauth/apple/' + (link ? 'link/start' : 'start') + '?next=/finished')
      assert.ok(page.url().startsWith(provider + '/authorize?'), 'browser reached the distinct provider site')
      const state = await page.locator('input[name=state]').inputValue()
      const name = 'auth_oauth_' + createHash('sha256').update(state).digest('hex').slice(0,24)
      flowBinding = (await context.cookies()).find(cookie => cookie.name === name)
      assert.ok(flowBinding, 'browser retained the exact flow binding cookie')
      return {state, code:'offline-apple-code'}
    }
    const submit = async (success) => {
      if (success) {
        await Promise.all([page.waitForURL(app + '/finished'), page.getByRole('button',{name:'Provider callback',exact:true}).click()])
      } else {
        const response = page.waitForResponse(r => r.url() === app + '/api/v1/auth/oauth/apple/callback' && r.request().postData()?.includes('auth_oauth_same_site_resume'))
        await page.getByRole('button',{name:'Provider callback',exact:true}).click()
        assert.ok((await response).status() === 401, 'switched original principal rejected')
      }
    }
    const pair = (rows, authenticated) => {
      assert.ok(rows.length === 2, 'one cross-site POST and one first-party continuation')
      assert.ok(rows[0].method === 'POST' && rows[0].site === 'cross-site' && !rows[0].resume, 'genuine cross-site initial POST')
      assert.ok(!rows[0].access && !rows[0].refresh && rows[0].binding, 'Lax auth absent but SameSite=None flow proof present')
      assert.ok(rows[1].method === 'POST' && rows[1].site === 'same-origin' && rows[1].resume, 'first-party POST continuation')
      assert.ok(rows[1].access === authenticated && rows[1].refresh === authenticated && rows[1].binding, 'original authentication cookies restored only in same-site context')
      assert.ok(rows.every(r => r.query_empty) && rows[1].referer_empty, 'provider code and state remain in POST body with no referrer')
      checks++
    }
    await page.goto(app + '/finished')
    await login('first')
    const cookies = await context.cookies()
    assert.ok(['auth_access','auth_refresh'].every(name => cookies.some(c => c.name === name && c.sameSite === 'Lax' && c.httpOnly)), 'normal auth cookies remain Lax')

    await reset(); await start(true); await submit(true)
    let summary = await result(); pair(summary.requests,true)
    assert.ok(summary.provider_calls === 1 && summary.first_links === 1 && summary.second_links === 0, 'original account linked once')

    await reset(); await login('first'); await start(true); await login('second'); await submit(false)
    summary = await result(); pair(summary.requests,true)
    assert.ok(summary.provider_calls === 1 && summary.first_links === 1 && summary.second_links === 0, 'switched account never exchanges or transfers identity')

    await reset(); await login('first'); await start(true); await login('first'); await submit(false)
    summary = await result(); pair(summary.requests,true)
    assert.ok(summary.provider_calls === 1, 'same account with a different session cannot complete an original-session link')

    await reset(); await login('first'); const query = await start(true)
    await page.goto(app + '/api/v1/auth/oauth/apple/callback?' + new URLSearchParams(query))
    assert.ok(page.url() === app + '/finished', 'ordinary GET callback remains usable')
    summary = await result()
    assert.ok(summary.requests.length === 1 && summary.requests[0].method === 'GET' && summary.requests[0].access && summary.requests[0].refresh, 'top-level GET retains Lax auth without continuation')
    assert.ok(summary.provider_calls === 2, 'ordinary callback exchanges once'); checks++

    await context.clearCookies(); await reset(); const loginProof = await start(false); const consumedBinding = flowBinding; await submit(true)
    summary = await result(); pair(summary.requests,false)
    assert.ok(summary.provider_calls === 3 && summary.first_links === 1, 'ordinary provider login works without a local session')
    // Even restoring the original browser proof cannot reopen consumed persistent state.
    await context.addCookies([consumedBinding])
    const replay = await page.evaluate(async proof => (await fetch('/api/v1/auth/oauth/apple/callback',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({...proof,auth_oauth_same_site_resume:'1'}),redirect:'manual'})).status, loginProof)
    assert.ok(replay === 401 && (await result()).provider_calls === 3, 'consumed flow cannot replay through the marker'); checks++

    await reset(); await start(true)
    let blocked = false
    page.on('console',message => {if (message.text().includes('frame-ancestors')) blocked = true})
    await page.evaluate(() => {const frame=document.createElement('iframe');frame.name='blocked-callback';document.body.append(frame);document.getElementById('provider-form').target='blocked-callback'})
    await page.getByRole('button',{name:'Provider callback',exact:true}).click()
    await page.waitForFunction(() => document.querySelector('iframe') !== null)
    for (let attempt=0; attempt<50 && !blocked; attempt++) await page.waitForTimeout(20)
    summary = await result()
    assert.ok(blocked && summary.requests.length === 1 && !summary.requests[0].resume && summary.provider_calls === 3, 'frame embedding cannot execute the first-party continuation'); checks++
    await context.close()
    console.log('Chromium cross-site OAuth: ' + checks + ' proof, session, login, replay and frame checks passed')
  } finally { await browser.close() }
}
main().catch(error => { console.error('Chromium OAuth continuation regression failed (' + error.name + ')'); process.exitCode=1 })
