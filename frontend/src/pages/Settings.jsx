import { API_URL } from '../api'
import { Badge } from '../components/Badge'
import CopyButton from '../components/CopyButton'
export default function Settings({health,onRefresh}){
 return <section className="card"><header className="card__header"><h3>System configuration</h3><button className="btn" onClick={onRefresh}>Check connection</button></header><div className="card__body"><p className="muted">Read-only runtime information. Backend model configuration is managed in backend/app/config.py. User administration is not exposed by the existing API.</p><dl className="kv">{[['API endpoint',API_URL],['Connection',<Badge tone={health===null?'neutral':health?'success':'critical'}>{health===null?'Checking API':health?'API reachable':'API unavailable'}</Badge>],['Service',health?.service||'—'],['Pipeline version',health?.pipeline||'—'],['Orchestration','LangGraph / LangChain'],['Knowledge retrieval','ChromaDB'],['Persistence','SQLite'],['OCR','Tesseract'],['Model provider','Ollama']].map(([k,v])=><div key={k}><dt>{k}</dt><dd>{v}{k==='API endpoint'&&<CopyButton value={API_URL}/>}</dd></div>)}</dl>
 </div></section>
}
