import { useState } from 'react'
import { analyzeText } from '../api'
import { Spinner } from './States'
export default function AnalyzePanel({ mode, busy, onRun }) {
  const [text,setText] = useState('')
  return <form className="panel" onSubmit={e=>{e.preventDefault(); if(text.trim()&&!busy) onRun(()=>analyzeText(text.trim()))}}>
    <h3 className="panel__title">{mode==='url'?'Inspect a URL':'Inspect a message'}</h3>
    <label className="eyebrow" htmlFor="scan-text">{mode==='url'?'URL':'Email or message content'}</label>
    <textarea id="scan-text" className="panel__input" rows={mode==='url'?3:7} maxLength={20000} placeholder={mode==='url'?'https://example.invalid/login':'Paste suspicious message content or email headers…'} value={text} disabled={busy} onChange={e=>setText(e.target.value)} required />
    <div className="panel__actions"><small className="muted">{text.length.toLocaleString()} / 20,000</small><button className="btn-gold" disabled={busy||!text.trim()}>{busy&&<Spinner/>} {busy?'Inspecting…':'Analyze'}</button></div>
  </form>
}
