import { apiBase } from './backend.ts'

export async function checkBackendHealth(base: string, signal: AbortSignal) {
  const response = await fetch(`${apiBase(base)}/health`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    credentials: 'omit',
    cache: 'no-store',
    redirect: 'error',
    signal,
  })
  if (!response.ok) throw new Error(`O back-end retornou HTTP ${response.status}.`)
  if (!response.headers.get('content-type')?.toLowerCase().includes('application/json'))
    throw new Error('A URL não respondeu com o status da API.')
  const body: unknown = await response.json()
  if (!body || typeof body !== 'object' || !('status' in body) || body.status !== 'online')
    throw new Error('A API não confirmou estar online.')
}
