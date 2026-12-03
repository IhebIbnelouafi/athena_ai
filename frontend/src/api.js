export const API_URL = (import.meta.env.VITE_API_URL || 'http://localhost:8000').replace(/\/$/, '')

// Turn a failed response into a readable error message.
async function fail(res) {
  const err = await res.json().catch(() => ({}))
  throw new Error(typeof err.detail === 'string' ? err.detail : 'Invalid request')
}

export async function getHealth() {
  const res = await fetch(`${API_URL}/health`)
  if (!res.ok) throw new Error('Backend error')
  return res.json()
}

export async function analyzeText(text) {
  const res = await fetch(`${API_URL}/api/analyze-text`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text }),
  })
  if (!res.ok) await fail(res)
  return res.json()
}

export async function analyzeFile(file) {
  const form = new FormData()
  form.append('file', file) // the name "file" must match the Python parameter name
  const res = await fetch(`${API_URL}/api/analyze-file`, {
    method: 'POST',
    body: form, // no Content-Type header here: the browser adds it with the right boundary
  })
  if (!res.ok) await fail(res)
  return res.json()
}
async function get(path) {
  const res = await fetch(`${API_URL}${path}`)
  if (!res.ok) await fail(res)
  return res.json()
}
export const getStats = () => get('/api/stats')
export const getHistory = (limit = 200) => get(`/api/history?limit=${limit}`)
export const getScan = id => get(`/api/history/${encodeURIComponent(id)}`)
export const getSystem = () => get('/api/system')
export const getEvaluations = () => get('/api/evaluations')
export async function downloadPdf(report) {
  const res = await fetch(`${API_URL}/api/report/pdf`, {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(report)})
  if (!res.ok) await fail(res)
  const url = URL.createObjectURL(await res.blob())
  const a = document.createElement('a'); a.href=url; a.download='athena-investigation.pdf'; a.click(); setTimeout(()=>URL.revokeObjectURL(url),1000)
}

export const getKnowledge = () => get('/api/knowledge')
