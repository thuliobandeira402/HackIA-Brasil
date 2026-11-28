import { test } from 'node:test'
import assert from 'node:assert/strict'
import { checkBackendHealth } from './backend-health.ts'

test('verifies the configured API using only a read-only GET /health', async (t) => {
  const signal = new AbortController().signal
  const fetch = t.mock.method(globalThis, 'fetch', async () =>
    Response.json({ status: 'online', motor: 'ativo' }),
  )
  await checkBackendHealth('https://audit.example/service/', signal)
  assert.deepEqual(fetch.mock.calls[0].arguments, [
    'https://audit.example/service/health',
    {
      method: 'GET',
      headers: { Accept: 'application/json' },
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      signal,
    },
  ])
})

test('a static dashboard fallback or an offline API does not pass', async (t) => {
  const signal = new AbortController().signal
  let response = new Response('<html></html>', {
    headers: { 'content-type': 'text/html' },
  })
  t.mock.method(globalThis, 'fetch', async () => response)
  await assert.rejects(checkBackendHealth('https://audit.example', signal), /status da API/)
  response = Response.json({ status: 'offline' })
  await assert.rejects(checkBackendHealth('https://audit.example', signal), /não confirmou/)
  response = new Response(null, { status: 503 })
  await assert.rejects(checkBackendHealth('https://audit.example', signal), /HTTP 503/)
})
