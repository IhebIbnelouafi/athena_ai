import { useState, useRef } from 'react'
import { Link, Mail, Image, FileText, ScanSearch } from 'lucide-react'
import AnalyzePanel from '../components/AnalyzePanel'
import UploadZone from '../components/UploadZone'
import ReportView from '../components/ReportView'
import { EmptyState, ErrorBanner, Skeleton } from '../components/States'
const modes=[['url','URL',Link],['email','Email / text',Mail],['image','Image',Image],['file','File',FileText]]
export default function Analysis({onComplete}) {
 const [mode,setMode]=useState('url'), [report,setReport]=useState(null), [busy,setBusy]=useState(false), [error,setError]=useState('')
 const headingRef=useRef(null)
 async function run(request){setBusy(true);setError('');setReport(null);try{const result=await request();setReport(result);onComplete();requestAnimationFrame(()=>headingRef.current?.focus())}catch(e){setError(e.message)}finally{setBusy(false)}}
 return <><section className="mode-tabs" aria-label="Input type">{modes.map(([id,label,Icon])=><button key={id} disabled={busy} aria-pressed={mode===id} className={mode===id?'mode active':'mode'} onClick={()=>{setMode(id);setError('');setReport(null)}}><Icon size={18}/>{label}</button>)}</section>
 {mode==='url'||mode==='email'?<AnalyzePanel key={mode} mode={mode} busy={busy} onRun={run}/>:<UploadZone key={mode} mode={mode} busy={busy} onRun={run}/>}
 {busy&&<section className="card" aria-live="polite"><h3>Investigation in progress</h3><p className="muted">The backend is inspecting the content. AI and OCR may take time.</p><Skeleton lines={4} tall/></section>}
 {error&&<ErrorBanner title="Analysis failed" message={error}/>}
 {report?<><p className="completion-notice" role="status">Investigation complete · Report received</p><ReportView report={report} headingRef={headingRef}/></>:!busy&&!error&&<EmptyState icon={ScanSearch} title="Ready to investigate">Submit content to see the verdict, security evidence and analysis details.</EmptyState>}</>
}
