import { ShieldCheck, ShieldAlert, AlertTriangle } from 'lucide-react'
export const KINDS = { url:'URL', email:'Email', image:'Image', pdf:'PDF', text:'Text' }
export const humanize = value => String(value ?? '').replace(/[_-]/g,' ').replace(/^./,c=>c.toUpperCase())
export const formatDateTime = value => { const d = new Date(value); return Number.isNaN(d.getTime()) ? String(value ?? '—') : d.toLocaleString() }
export function verdictMeta(label) { return ({safe:{tone:'success',label:'Safe',Icon:ShieldCheck}, suspicious:{tone:'warning',label:'Suspicious',Icon:AlertTriangle}, phishing:{tone:'critical',label:'Phishing',Icon:ShieldAlert}})[label] || {tone:'neutral',label:humanize(label)||'Unknown'} }
export function severityMeta(severity) { return {label:humanize(severity),tone:({high:'critical',medium:'warning',low:'warning',info:'neutral'})[severity]||'neutral'} }
