import { useEffect,useState,useRef } from 'react'
import { History as HistoryIcon } from 'lucide-react'
import { getHistory,getScan } from '../api'
import ScanTable from '../components/ScanTable'
import ReportView from '../components/ReportView'
import { Skeleton, EmptyState, ErrorBanner } from '../components/States'
export default function History({revision,onNew}){
 const [rows,setRows]=useState([]),[loading,setLoading]=useState(true),[error,setError]=useState(''),[refresh,setRefresh]=useState(0),[filter,setFilter]=useState('all'),[search,setSearch]=useState(''),[selected,setSelected]=useState(null),[report,setReport]=useState(null),[opening,setOpening]=useState(false),[detailError,setDetailError]=useState('')
 const seq=useRef(0)
 useEffect(()=>{let active=true;getHistory().then(r=>{if(active){setRows(r);setError('')}}).catch(e=>{if(active)setError(e.message)}).finally(()=>{if(active)setLoading(false)});return()=>{active=false}},[revision,refresh])
 useEffect(()=>()=>{seq.current++},[])
 async function open(id){const n=++seq.current;setSelected(id);setReport(null);setOpening(true);setDetailError('');try{const r=await getScan(id);if(n===seq.current)setReport(r)}catch(e){if(n===seq.current)setDetailError(e.message)}finally{if(n===seq.current)setOpening(false)}}
 const visible=rows.filter(r=>(filter==='all'||r.label===filter)&&`${r.filename||'Pasted text'} ${r.kind} ${r.model}`.toLowerCase().includes(search.toLowerCase()))
 function reload(){setLoading(true);setRefresh(x=>x+1)}
 return <><div className="history-tools"><input aria-label="Search investigations" placeholder="Search input, type or engine" value={search} onChange={e=>setSearch(e.target.value)}/><select aria-label="Filter verdict" value={filter} onChange={e=>setFilter(e.target.value)}>{['all','phishing','suspicious','safe'].map(v=><option key={v}>{v}</option>)}</select><button className="btn" onClick={reload}>Refresh</button></div><p className="muted history-count">Latest {rows.length} stored investigations · {visible.length} shown</p>
 {loading?<Skeleton lines={5}/>:error?<ErrorBanner message={error} onRetry={reload}/>:visible.length?<ScanTable rows={visible} selectedId={selected} onOpen={open}/>:<EmptyState icon={HistoryIcon} title={rows.length?'No matching investigations':'No investigations yet'} action={<button className="btn" onClick={onNew}>New investigation</button>}>Stored scans appear here after successful analysis.</EmptyState>}
 {opening&&<Skeleton lines={4}/>} {detailError&&<ErrorBanner message={detailError} onRetry={()=>open(selected)}/>} {report&&<ReportView report={report}/>}</>
}
