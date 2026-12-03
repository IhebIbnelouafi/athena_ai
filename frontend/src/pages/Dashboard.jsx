import {useEffect,useState,useCallback} from 'react'
import Sidebar from '../components/Sidebar'
import Topbar from '../components/Topbar'
import {getHealth,getStats} from '../api'
import Analysis from './Analysis'
import History from './History'
import Settings from './Settings'
import {Overview, Evidence, Analytics, Monitoring} from './Workspace'
import '../styles/dashboard.css'
const titles={overview:['Overview','Security posture and stored investigation activity.'],analyze:['AI Analyst','Inspect suspicious content before trusting it.'],history:['Investigations','Review previously stored investigations.'],threats:['Threat Intelligence','Inspect indicators and technical evidence from stored reports.'],knowledge:['Knowledge Base','Review retrieved security knowledge and citations.'],analytics:['Analytics','Explore recorded security and AI performance.'],monitor:['System Monitoring','Review observable service status and execution data.'],settings:['Settings','Inspect your system configuration.']}
export default function Dashboard({onExit}){
 const [page,setPage]=useState('overview'),[health,setHealth]=useState(null),[stats,setStats]=useState(null),[statsError,setStatsError]=useState(''),[revision,setRevision]=useState(0)
 const refresh=useCallback(()=>{getHealth().then(setHealth).catch(()=>setHealth(false));getStats().then(s=>{setStats(s);setStatsError('')}).catch(e=>{setStats(null);setStatsError(e.message)})},[])
 useEffect(()=>{refresh();const timer=setInterval(refresh,30000);return()=>clearInterval(timer)},[refresh])
 function completed(){setRevision(x=>x+1);refresh()}
 return <div className="dash"><Sidebar active={page} onNavigate={setPage} onExit={onExit}/><main className="main" id="workspace"><Topbar title={titles[page][0]} subtitle={titles[page][1]} online={health===null?null:!!health}/>
 {page==='overview'&&<Overview stats={stats} error={statsError} refresh={refresh} revision={revision} onNavigate={setPage}/>}
 <div hidden={page!=='analyze'}><Analysis onComplete={completed}/></div>
 {page==='history'&&<History revision={revision} onNew={()=>setPage('analyze')}/>}
 {(page==='threats'||page==='knowledge')&&<Evidence key={page} kind={page} revision={revision}/>}
 {page==='analytics'&&<Analytics revision={revision}/>}
 {page==='monitor'&&<Monitoring health={health} refresh={refresh} revision={revision}/>}
 {page==='settings'&&<Settings health={health} onRefresh={refresh}/>}</main></div>
}
